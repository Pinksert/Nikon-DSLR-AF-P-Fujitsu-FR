# D300 AF-P 导出（v2 / `d300_afp_analysis_export (1).md`）本地复核

> 复核对象：`D:/download/d300_afp_analysis_export (1).md`（更新时间 2026-12-18，下称 **v2 导出**；上一版存档见 `work/D300_AFP_emulator_export.md`）。
> 复核材料：`d300_repo/A3000111.bin`（524,290 B，BASE `0x80000`）、`d300_repo/B3000111.bin`（7,340,032 B，BASE `0x40000`）、`fw_d600/v102|v103/unpacked/a91001020{0,2}.bin`（TX19A，BASE `0xBFC00000`）；Ghidra FR 工程 `D300` 定向反汇编（`gh/out/d300b_v2_*.txt`、`d300b_sites105/106.txt`、`d300b_17e_cluster.txt`、`d300b_21f_cluster.txt`）与 TX19A 干净反汇编（`work/d600a_dis102|103.pkl`、`gh/out/d300a_full.txt`）。

## 0. 结论摘要

- **数据类断言全部复核一致**：基址/大小、PTP 标准/厂商分发表、DeviceProp 总表 206 项及索引 122..129、描述符块 `0x234EB2..`、焦距/光圈表、`0x9F58D105/106` 引用数 56/10/0、v2 新增的两张同步表与 `id=0x26` 项、回调/写者函数地址与行级逻辑，均与本地二进制一致。
- **D300 A 的 F 卡口协议与对照表全部复核通过**：23 条 D300 命令及其 `tx_len/rx_len`、构造点、`0x45622/23/25/26/27/2C` 缓冲字段、`0x0560/0x0562/0x0566` 收发引擎均逐条对上。
- **发现 7 处需要更正的断言**（详见 §2）：
  1. **门控不等式写反**：`0xFFFF490F` 条件应为 **`>= 3`**（不是 `< 3`），即 `490F >= 3 && 4944 == 4` 才进入 AF-P 新路径（`EF`/`B6`）。
  2. **`0x2C` 不是命令**：`0xBFC50F1C` 是命令 `0x28` 的 `tx_len=1` 处；`0x2C` 是 `rx_len=44`，写入 `0xFFFF551E`，不是 `buf[0]`。D600 实际另有 `0x22/0x25/0x27/0x28` 四条旧命令（`0xbfc50ed0`），D300 没有。
  3. **漏列 1.03 新命令 `0xC8`**：`0xbfc50fa4` 内部重算 AF-P 门控 `a2==1`（旧解码记作 `r6`，实为 GPR6=`a2`）选 `0xC8 (rx=8)`，否则 `0xC2 (rx=4)`；1.02 无 `0xC8`。1.03 真正新增的是 **`0xB6`、`0xC8`、`0xEF` 三条**。
  4. **`0xEF` 的 `buf[3]` 条件地址笔误**：实际是 `0xFFFF4DCF` bit2（`addiu v0,19919` = `0x4DCF`），不是 `0xFFFF4DB7`。
  5. **`0x9F58D105` 位域/回调门控映射错误**：7 个 PTP 镜头属性回调（`0xD0E0..0xD0E6`）的门控全部是 **`btsth 0x40`（bit6）**，不是 bit4；`0xD0E2` 组装的三个位是 `bit5→out0`、`bit4→out1`、`bit3→out2`；回调 `0x12F40A` 镜像的也是 bit6（不是 bit4）到 `0x9F58D874 bit0`。全部 56 处 `0x9F58D105` 引用中 44 处直接 `btsth 0x40`。
  6. 待办 3 已有答案：**D600 A 1.03/1.02 都不存在 `0xDB` 命令**（无任何 `li ...,0xdb` 作为命令写入 `0xFFFF5528`），`0xDB` 是 D300 独有。
  7. 小地址误差：表 1（`0x1CA778`）的引用指令在 `0x178FE4`（6 字节指令覆盖 `0x178FE4..0x178FE9`），不是 `0x178FE6`。
- 额外把 v2 待办 1 的 `0xEF` 第 4..6 字节打包逻辑拆出（见 §3.1）。

---

## 1. 已复核一致的内容

### 1.1 D300 B 表与常量（`B3000111.bin`，BASE `0x40000`）

| 项目 | 复核结果 |
|---|---|
| PTP 标准分发表 `0x1CA0A0` | `0x1014→0x168742`、`0x1015→0x168770`、`0x1016→0x16879E`（`u16 op,u16 0,u32 fn`，8B/项）一致 |
| Nikon 厂商分发表 `0x1C9FA0` | `0x90C7→0x169E4E`（`0x1C9FA0`）、`0x90C8→0x169F1A`、`0x90CA→0x16A16C`（`0x1C9FB8`）一致 |
| DeviceProp 总表 `0x1CAE6C` | 206 项（索引 0..205，索引 206 起已非表）；122..129 的 `p_desc / fn_set / fn_get` 与 v2 逐项一致；`fn_set=0` 除 122 为 `0x18ADD8` 外均 0 |
| 描述符块 文件 `0x234EB2..0x234EFD` | `e6d0 0400 0040 0640 0600 e5d0 0400 008c 00… e4d0 0600 0088 1300 0088 1300 00… e3d0 0600 … e2d0 0200 0001 0100 e1d0 0200 0001 0101 0001 e0d0 0200 0000 0000 00 c5d0 02…` 与导出全部一致 |
| `0x9F58D105/106/104` 引用 | 56 / 10 / 0 处，地址清单与 `work/d300b_sites105.txt`、`d300b_sites106.txt` 一致；逐点反汇编（`gh/out/d300b_sites105.txt`、`d300b_sites106.txt`）确认均为读者（上一轮结论保持） |

### 1.2 v2 新增：A↔B 同步表与 `id=0x26` 写路径（§2.5）

| 断言 | 复核结果 |
|---|---|
| 表 1 `0x1CA778`，步长 `0x0C`：`id, ram_addr, len` | 索引 37 `0x1CA934` = `(0x26, 0x9F58D105, 0x1E)` ✅；被 `0x178FD4` 附近函数引用：`0x178FE4 ldi:32 0x1ca778,r8`（`d300b_v2_ptpmem.txt`），随后按 `+0xC` 遍历匹配 `id/len` |
| 表 2 `0x1BC020`，步长 `0x10`：`ram_addr, len, flag, on_update_fn` | 共 70 项（索引 0 为占位，真实 id 1..0x45）；索引 38 `0x1BC280` = `(0x9F58D105, 0x1E, 0, 0x0012F40A)` ✅；发送函数 `0x12E26A ldi:32 0x1bc020,r12; lsl 0x4; add` 确认按 id 索引表 2（`d300b_v2_sender.txt`） |
| 表驱动写入者 `0x12E412..0x12E45C` | 函数逐行核对：`0x12E412 ldi:32 0x9f58da80,r4`（接收长度/上限）、`0x12E418 ldi:32 0x9f58d858,r5`（当前表项指针）、`0x12E424 ldi:32 0x9f58d87c,r6`（RX 暂存缓冲）；取 `entry+8`（flag）：0 → 比较 `entry+4`(len) 与 `[0x9F58DA80]`，片段循环 `ldub @(r13,r6),r12; _stb r12,@(r13,r0)`，逆序写入；保存指令 `0x12E45A _stb r12,@(r13,r0)` ✅。1 → `0x12E48A` 返回；其余 → `0x12E45E` 分支走另一条缓冲（`0x9F58DA82`/`0x9F58D08C`） |
| 更新回调 `0x12F40A` | 逐行核对：读 `0x9F58D105`；`lsl2 0x19; lsr2 0x1f` 抽出 **bit6**；与 `[0x9F58D874]&1` 比较，不同则 `0x9F58DEE4=1`；延时槽 `_add 0x1,r5` 使 `r5=0x9F58D874`；`btsth 0x40,@r4`（bit6）为 1 → `borl 0x1,@0x9F58D874`，为 0 → `bandl 0xe,@0x9F58D874`；最后 `0x9F58DEBC |= 4` ✅（但镜像的是 **bit6**，见 §2 E5） |
| 队列/锁/打包函数 | `0x12E636`：`ldi:32 0x9f58d500,r8`，`li r4,0x11; int 0x40` 锁信号量，随后 `0x124F4E` 取队列、`0x124F46` 释放等与导出一致；`0x12E26C` 起使用表 2 索引并做 `0x44/0x1F/0x0F` 等长度分支（细节见 `d300b_v2_sender.txt`） |

### 1.3 D300 A 的 F 卡口协议（§4，全部复核通过）

- **缓冲区/引擎字段**（`gh/out/d300a_full.txt`）：
  - `0x0A944C..0x0A95EE` 收发引擎：`0x45625` 发送索引（`0xA9450`/`0xA958C`）、`0x45622` 发送长度（`0xA9452`/`0xA958C`）、`0x45623` 接收长度（`0xA9492`/`0xA95CE`）、`0x45626` 接收索引（`0xA95C8`）、`0x45627` 命令回显（`0xA94B8`，`cmp #0x40`）、`0x4562C` 命令/数据缓冲（`0xA94A4`/`0xA95A6`）全部对上。
  - 底层串行收发 `0x0A9560`：`ldi:20 0x560,r4`；通过 `r0 = r4+2` 操作 `0x0562`（`bandl 0xe/0xd`、`borl/borh`），`ldi:8 0x6,r13; sth r0,@(r13,r4)` 写 `0x0566`（数据口）✅。
- **23 条命令**：从全量反汇编自动提取到 **24 个构造点 / 23 个不同命令**（`D3` 有两处，另有 `0x0a9028` 的第三处），`cmd/tx/rx` 全部与导出一致，清单见 `work/d300a_command_table.tsv`。导出每行的 D300 构造点（命令存储 PC）与清单逐一相同：例如 `0x26@0x0A716C`、`0xC2@0x0A7186`、`0xE7@0x0A71A0`、`0xDB@0x0A7B84`、`0xDC@0x0A7BA8`、`0xF1@0x0A79C8` 等。

### 1.4 D600 A 1.03 对应命令（§4.2）

- 用 `work/d600a_dis103.pkl` + `tx19a_census` 事件（含 ROM 指针表解析）提取并对分支路径逐段人工核对，**导出表格里 22 条共享旧命令 + `0xB6` + `0xEF` 的 D600 构造点与长度全部正确**（`0x2C` 行除外，见 §2 E2）；完整表见 `work/d600a_103_command_table.tsv`。
  - 例：`0xB6` 在 `0xbfc53500`：`0xbfc5351e sb 0xb6→buf`、`0xbfc53526 sb 3→0x551D`、`0xbfc53530 sb 0→0x551E`，随后 `0xbfc53536 li a0,0x1388; jal 0xbfc541f8`、`jal 0xbfc51ebc`、`jal 0xbfc52348`、等待 `0xFFFF493B bit0`、循环中调 `0xbfc50fa4`（C8/C2 轮询）—与导出描述一致。
  - `0xEF` 在 `0xbfc5115c`：先 `jal 0xbfc51238`（构建 `0xEA`, tx=2, rx=0），再置 `buf[2]=旧 buf[1]`、`buf[0]=0xEF`、tx=7、rx=0、`buf[3] = (0xFFFF4DCF bit2)?1:2`；与导出差异仅在常量地址（§2 E4）。
  - `0xE7` 与 `0xEF` 的门控分支：`0xbfc50ffc` 门控成立（v0=1）→ 落空走 `jal 0xbfc5115c`（EF）；不成立 → `jal 0xbfc5113c`（E7）✅。

### 1.5 §4.3 `0xE7` 第二字节位逻辑

- D300 A `0x0A719A..0x0A7200`：初值 `0x50→0x3F803`；`bit1 = (hword[0x3F136] != 0)`；`bit0 = (0x4561C bit0 && 0x3F81C bit1)`；`bit5 = (0x3F0EB bit2)`（见 §4.2 行内）。
- D600 A 1.03 `0xbfc5103c..0xbfc51138`：初值 `0x50`；`bit0 = !(0xFFFF5516 bit0) && !(0xFFFF493D bit1)`；`bit1 = (hword[a1+0x0C] & 0xEFFF)==0`（主路径及 `0x4896==3` 分支）；`bit5 = 0xFFFF0039 bit2`。两侧逐位对上导出表。

---

## 2. v2 导出勘误（按严重度）

### E1（高）门控条件不等式写反：`490F >= 3` 而非 `< 3`

导出 §4.2 的 `0xEF` 行、§2.5 之前的表述均为 `0xFFFF490F < 3 && 0xFFFF4944 == 4`；实际应为 **`0xFFFF490F >= 3 && 0xFFFF4944 == 4`**。

依据（MIPS16e 语义，`gh/ghidra/.../mips16.sinc`）：
- `SLTIU rx, imm`: `t8 = zext(rx < imm)`（置 T=1 当且仅当 rx<imm）；
- `CMPI rx, imm`: `t8 = rx ^ imm`（T!=0 当且仅当 rx!=imm）；
- `BTNEZ target`: `if (t8 != 0) goto target`。

因此 `bfc50ffc` 门控代码：
```
bfc51004 lbu v0,0x490f
bfc51008 sltiu v0,3        ; T=1 若 490F<3
bfc5100a btnez 0xbfc51022  ; 490F<3 → li v0,0（假）
bfc51012 lbu v0,0x4944
bfc51016 cmpi v0,0x4       ; T=0 若 4944==4
bfc51018 btnez 0xbfc51022  ; 4944!=4 → li v0,0（假）
bfc5101c li v0,0x1         ; 真：490F>=3 且 4944==4
...
bfc51028 btnez 0xbfc51036  ; v0!=1 → 0xbfc5113c(E7)；v0==1 落空 → 0xbfc5115c(EF)
```
即门控真 → `jal 0xbfc5115c`（EF），与导出的“EF 替代 E7”结论方向自洽；若按 `<3` 则 `btnez` 会在 `<3` 时跳到假分支，EF 永远不可达。14 个函数里的同一门控（`bfc263d0 … bfc6eb64`）同理均为 **`>=3 && ==4`**。

> 修正同步：`D600A_image_analysis.md` §9/§17.3 中原写的 `490f < 3` 亦按此更正。

### E2（高）`0x2C` 不是命令；D600 还漏列 `0x22/0x25/0x27/0x28`

- 导出表行 `0x2C | tx_len 1 | rx_len — | D300 未检出 | D600 0xBFC50F1C | 非 AF-P（D600 1.02 0xBFC507F2 已存在）`。
- 实际 `0xbfc50ed0`（1.03）/ `0xbfc507b0`（1.02）通过表 `0xBFCBAFE4`（1.03）或 `0xBFCBA210`（1.02）取指针：
  - `+0x0C` 得到 `a1 = 0xFFFF551E`（**rx_len 字节**，1.03；1.02 为 `0xFFFF550E`）；
  - `+0x10` 得到 `v1 = 0xFFFF5528`（**命令缓冲**，1.03；1.02 为 `0xFFFF5518`）。
- 分支对 `a3 = [0xFFFF551F?]`（响应/状态码，先来自 `+0` 指针 `0xFFFF551F`）做 `cmpi 1/2/3/4`：
  - `1 → buf[0]=0x22, rx_len=0x1B (27)`；`2 → buf[0]=0x25, rx_len=0x28 (40)`；`3 → buf[0]=0x27, rx_len=0x28 (40)`；`4 → buf[0]=0x28, rx_len=0x2C (44)`；四条 `tx_len=1`。
- 所以 **D600 没有命令 `0x2C`**；`0x2C` 是命令 `0x28` 的接收长度。导出把 `0x551E=0x2C` 的存储误判为命令字节，并把 `0xbfc50f1c`（`tx_len=1` 写入点）当作“构造点”。这四条命令 1.02 就有、D300 没有，属 **D600 独有旧命令族**。
- 另外 `0xbfc52bb4/0xbfc52bca` 在 `0xbfc52b94` 里条件写 `buf[0]=0x11 / 0x14`（1.02/1.03 都有），更像缓冲状态机写入，不在导出表内；未确认它们会单独进入发送队列（`tx_len` 未见随之设置）。

### E3（中）1.03 新命令是三条：`0xB6`、`0xC8`、`0xEF`（漏了 `0xC8`）

- `0xbfc50fa4`（叶函数，被 `0xbfc50c58 / 0xbfc52590 / 0xbfc52e7c / 0xbfc53020 / 0xbfc53198 / 0xbfc53500` 调用）：
```
bfc50fa4..fc0  lbu v0,0x490f; sltiu v0,3; btnez fc6
               lbu v0,0x4944; cmpi v0,4; btnez fc6
               li a2,1 ; b fc8 / fc6: li a2,0      ; a2 = AF-P 门控 (490F>=3 && 4944==4)
bfc50fd4 movr32 v0,a2       ; 旧解码显示为 "movr32 v0,r6"（GPR6=a2），并非外部参数 r6
bfc50fd6 zeb v0
bfc50fd8 cmpi v0,0x1
bfc50fda btnez 0xbfc50fe8   ; a2 != 1 → 0xC2 路径
bfc50fde li v0,0xc8 ; sb → buf ; li v0,0x8 ; b → 0xbfc50fee
bfc50fe8 li v0,0xc2 ; sb → buf ; li v0,0x4
bfc50fee sb v0,0x0(a3)      ; a3 = 0xFFFF551E（rx_len）：8 或 4
bfc50ff0..ff6 li 1 ; sb → 0x551D（tx_len=1）
```
- 即 `a2==1（门控真）→ 0xC8 (rx=8)`；`a2!=1（门控假）→ 0xC2 (rx=4)`。1.02 只有单独的 `0xC2` 构造（`0xbfc50884`），**无 `0xC8`**；1.03 新增 `0xC8`。因此 1.03 的新命令是 **3 条**（`0xB6 / 0xC8 / 0xEF`），导出只列了 `0xB6 / 0xEF`。
- `0xC8/0xC2` 在 `0xB6` 流程里用于轮询：`0xbfc53500` 在 `0xbfc53550 jal 0xbfc50fa4`（延时 `0xc350`=50 ms）→ `jal 0xbfc52348` → 循环直到状态字节归零。

### E4（中）`0xEF` `buf[3]` 条件地址：`0xFFFF4DCF`，不是 `0xFFFF4DB7`

`0xbfc5118e..0xbfc511a6` 原始解码：
```
bfc5118e f7ff4aff  lui v0,0xffff
bfc51190 ...       (delay/part)
bfc51192 f5c9      addiu v0,19919      ; 19919 = 0x4DCF → 0xFFFF4DCF
bfc51196 65da      mov32r s8,v0
bfc51198          btst bit2,0x0(s8)   ; bit2 (0x04)
bfc5119a btnez 0xbfc511a4 → li v0,1
bfc5119e li v0,2 ; b 0xbfc511a6
bfc511a6 sb v0,0x0(v1)                ; v1 = buf+3
```
所以 `buf[3] = (0xFFFF4DCF & 4) ? 1 : 2`。

### E5（高）`0x9F58D105` 的位域/回调门控：实际以 bit6 (`0x40`) 为准

对 `d300b_v2_ptpcb.txt`（`0x18AFD8..0x18B360` 七个回调）与 56 处引用点统计：
- `btsth 0x40`（按 FR 语义 `mask = (u4<<4)`；`0x40` = bit6，不是 bit4）共 **44** 处；另有 1 处 `btsth 0x20`；其余为整字节读取/拷贝。
- **`0xD0E0/D0E1/D0E2/D0E3/D0E4/D0E5/D0E6` 的有效性门控全部是 `btsth 0x40`（bit6）**：
  - `0x18AFD8`（D0E0）：`0x18B004 btsth 0x40`；为 0 时值=0，否则取 `[0x9F58D106+8]`；与旧值比较，不同则写回并返回 1。
  - `0x18B02C`（D0E1）：`lsl2 0x19; lsr2 0x1f` 抽 **bit6**；比较旧值，变化则调 `0x17E3DC` 更新并调 `0x17E8D8`。
  - `0x18B084`（D0E2）：`0x18B0B2 btsth 0x40` 门控；随后 `btsth 0x20`(bit5)→输出 bit0、`btsth 0x10`(bit4)→输出 bit1、`btstl 0x8`(bit3)→输出 bit2；`LensID∈{0x64,0x95,0x9B,0x9D}` 时 `&0xFD` —— 导出写成“bit4==0 返回 0；bit2→out0、bit1→out1、bit3→out2”均需按此更正。
  - `0x18B12C/0x18B1E0`（D0E3/D0E4）：`btsth 0x40` 门控；索引 `[0x9F58D106+0xA]` / `+0xB` → `u32[0x1C3848+idx*4] × 10`（`mulu 0xa`）；`0x18B15E`/`0x18B212` 取数。
  - `0x18B294/0x18B31A`（D0E5/D0E6）：`btsth 0x40` 门控；`[0x9F58D106+0xC]` / `+0xD` → `(raw+1)>>1`，与 `0x50` 比较后取 `0x1CBC92` 表项或 `+0x9E` 偏移；与导出一致（仅门控位为 bit6）。
- 回调 `0x12F40A`（§2.5）同样抽出并镜像 bit6，而非 bit4（见 §1.2）。
- 结论：`0x9F58D105` 的 bit6 是**所有 B 侧镜头属性/同步逻辑的总有效性位**；bit5/bit4/bit3 参与 LensType 组装。导出 §2.2/§2.3/§2.5 里把 bit4 当“CPU 镜头在位”、把门控写成 bit4 的表述应统一替换为 bit6（`0x40`）；“bit3/2/1 → LensType bit2/0/1”应改为 “bit5/bit4/bit3 → out bit0/1/2”。

### E6（低）小地址/计数

- 表 1 引用：`0x178FE4 ldi:32 0x1ca778,r8`（6B 指令，结束于 `0x178FE9`），导出写 `0x178FE6` 是其中间地址；建议写作 `0x178FE4`。
- 表 2 共 **70** 个 16B 槽（索引 0 占位；真实 id `0x01..0x45` 共 69 条）；导出“共 69 项”若按有效 id 计可行，建议注明含占位共 70 槽。

### E7（信息）待办 3 已解决：D600 无 `0xDB`

- 在 `d600a_dis103.pkl` 全量 263k 条指令中搜索 `li ...,0xdb` 仅 2 处、均不在 `0x5528/551D/551E` 近旁（`0xbfc559a4`、`0xbfcb3f6a`，与 F 卡口命令缓冲无关）；`0xbfc4e000..0xbfc56000` 内所有 `buf[0]` 写入值为 `{0x11,0x14,0x22,0x25,0x26,0x27,0x28,0x40,0x41,0xB6,0xC2,0xC5,0xC8,0xD1..0xD6,0xDA,0xDC,0xE0,0xE3,0xE7,0xE8,0xEA,0xEC,0xEF,0xF1,0xFD,0xFE}`，其中无 `0xDB`。D600 1.02 同样没有。故 `0xDB` 为 D300 A 独有（tx=2,rx=0）。

---

## 3. 对 v2 “待办”的推进

### 3.1 待办 1（部分完成）：`0xEF` 帧 4..6 字节的打包逻辑（`0xbfc5115c` 尾段）

在 `0xbfc511a8..0xbfc51230`（`work/d600a_dis103.pkl`）：

```
; 0xbfc511a8 lw v0,0x4(s0) = [0xBFCBB014+4] = 0xFFFF492C（指针, 存 s2）
; s8(fr) = 0xFFFF493E；btst bit5 @0xFFFF493E → T
; movfp s2  (0xBFC511B8; MOVFP r32: fp ← s2 = 0xFFFF492C)
;   btnez → bset bit2 @0xFFFF492C；否则 bclr bit2 @0xFFFF492C  ⇒ 0xFFFF492C.bit2 ← 0xFFFF493E.bit5
; s4 = [s0+8] = 0xFFFF4FFF（指针）；s8=s4；btst bit0 @0xFFFF4FFF
;   if bit0==0: jal 0xbfc4cb10；返回==1 → (movfp s2; bset bit0 @0xFFFF492C)，否则 (movfp s2; bclr bit0 @0xFFFF492C)
;   ⇒ 0xFFFF492C.bit0 ← (0xFFFF4FFF.bit0==0 && 0xBFC4CB10()==1)
; a2 = [s0+0xC] = 0xFFFF492D（指针）；v1 = [s0+0x10] = 0xFFFF4828（指针）
; movfp s4  (0xBFC511EE; fp ← s4 = 0xFFFF4FFF)
; 条件读 [0xFFFF4FFF].bit0、[0xFFFF4828+0xB] / +0xC 的低 4 位（lbu+sll 28）等，决定 v0 = 6 或 4
; lbu a3,0x0(a2); bfins a3,v0,4,2; sb a3,0x0(a2)  (BFINS 语义见 §6：a3[4:2] ← v0[2:0])
;   → 把 0xFFFF492D 字节的 bits4..2 写成 v0[2:0]（4=100 或 6=110），随后 bclr bit0/bit1 @0xFFFF492D
; buf[4] = byte[0xFFFF492C]  （0xBFC51222 movr32 v0,s2; lbu; sb v0,0x4(s1)；取位更新后的值）
; buf[5] = byte[0xFFFF492D]  （写入上述 bfins 结果）
; buf[6] = 0
```

因此 7 字节 `0xEF` 帧为：
`[0]=EF, [1]=旧buf[1], [2]=旧buf[1], [3]=(0xFFFF4DCF bit2)?1:2, [4]=0xFFFF492C（先更新 bit2/bit0 后的字节）, [5]=0xFFFF492D 的 bfins(bits4..2=v0, bit0..1=0), [6]=0`。

`0xbfc51238`（`0xEA`，在 `0xEF` 前调用）：`buf[0]=0xEA, tx=2, rx=0`；`buf[1]` 按 `0xFFFF492F` 的 bit6/bit5、`0xFFFF4828+0xB/+0xC` 低4位、`0xFFFF493D` bit3 及 `0xFFFF5569 >= 9` 等条件取 `0/2/3`（见 `d600a_dis103.pkl` `0xbfc51260..0xbfc512d4`；表 `0xBFCBB028` 的 `+0x10` 为 `0xFFFF493D`，不是 `0xFFFF4FFF`）。

### 3.2 待办 2 / 4（由最新版导出 §4.4–4.6 进一步推进，见 §5）

- 待办 2（D300 A 等价“镜头识别条件”）：**已解决一半**。D600 A 的 `0xFFFF490F` 并非“无写者”，而是命令 `0x40`（tx=1, rx=7）回读的 `rx[0]`，由散写循环（`0xbfc527c0` 内 `0xbfc52a72 sb v1,@(v0)`，表 `0xBFCC1060`）写入；D300 A 的 1:1 等价字段是 **`0x0003F7F5`**（命令 `0x40` 回读 `rx[0]`，`0x0A8934` 起的循环，表 `0x0E66B4`）。`0xFFFF4944==4` 在 A 镜像不来自镜头回读表；其写者为 `0xbfc50ab0`（复位清零）与 `0xbfc526e0`（把 `u8[0xFFFF5565]` 拷入 `u8[0xFFFF4944]`，见 §7.2）；且 `0xbfc52590` 内门控比较的是 `u8[0xFFFF5565]==4`（`lwsp v0,4(sp)`），不是 4944。详见 §5.2。
- 待办 4（B 侧 ASIC 窗口与 `0x16F1C0` 线索）：本轮未复核。

---

## 4. 产物

| 文件 | 内容 |
|---|---|
| `work/d300a_command_table.tsv` | D300 A 23 条命令 × 构造点 / tx_len / rx_len（来自全量反汇编自动提取） |
| `work/d600a_103_command_table.tsv` | D600 A 1.03 全部 31 个 `buf[0]` 写入（29 条带 tx/rx + 0x11/0x14 状态写），标注 1.02 是否存在、与 v2 导出逐行比对结果 |
| `gh/out/d300b_v2_writer.txt`、`v2_sender.txt`、`v2_cb.txt`、`v2_sem.txt`、`v2_ptpmem.txt`、`v2_ptpcb.txt` | D300 B 定向反汇编（Ghidra `D300` 工程，`B3000111.bin`，BASE `0x40000`） |
| `work/d600a_dis102.pkl` / `d600a_dis103.pkl` | TX19A 干净反汇编缓存（本轮复核用） |


---

## 5. 最新版导出（下载目录 360 行版，含 §4.4–§4.6）增量复核

> 复核期间 `D:/download/` 下的导出被更新为 360 行版本（新增 §4.4 三条 AF-P 命令、§4.5 回读散写表、§4.6 挂接点与洞穴）。以下只记增量结论与新增勘误；前文 §1–§4 仍适用（其中若干旧断言在新版里仍未修正）。

### 5.1 新版新增断言的复核结果

| 新版断言 | 复核结果 |
|---|---|
| §4.5 D600 `0x40` 回读表 `0xBFCC1060` → `0xFFFF490F..14, 0xFFFF551B`；D300 对应 `0x0E66B4` → `0x3F7F5..` | ✅ 实测 D600 1.03：`0xbfc52a6c lw v0,0x1060(a3)` 的散写循环 `0xbfc52a6a..0xbfc52a7e`；`0xbfc52b3e cmpi a3,0x40; bteqz 0xbfc52a5c` 确认按回显命令 `[0xFFFF5522]==0x40` 进入。表 `0xBFCC1060` = `[490F,4910,4911,4912,4913,4914,551B,48E6]`。D300 A：`0x0A8922 ldub @r7; cmp #0x40`；`0x0A8932..0x0A894A` 循环用表 `0x0E66B4` = `[3F7F5,3F7F6,3F7F7,3F7F8,3F7F9,3F7FA,4566E,3F7CC,…]`；`rx[0]→0x3F7F5` 成立 |
| §4.5 `0x26` 表 `0xBFCC107C` / D300 `0x0E66D0` | ✅ D600 表 = `[48E6,48E7,48E8,48E9,4900,4901,4908,4909]`；D300 表 = `[3F7CC,3F7CD,3F7CE,3F7CF,3F7E6,3F7E7,3F7EE,3F7EF]`，与导出行完全一致 |
| §4.5 `0xC2` 表 `0xBFCC109C` / D300 `0x0E66F0`；`0xC8` 表 `0xBFCC10CC` | ✅ D600：`[492F,4930,551C,4931, …]`（C2 前4项）与 `[492F,4930,551C,4931,5575,493A,493B,493C]`（C8 8项）；D300：`[3F812,3F813,45621,3F814, …]`。分发 `0xbfc52b46 cmpi 0xc2→0xbfc528a2`、`0xbfc52b62 cmpi 0xc8→0xbfc5290c` 确认 |
| §4.5 C8 额外行为：`lb 0xFFFF5575 → sb 0xFFFF4939`；随后判 `0xFFFF493B bit1/bit4`、`0xFFFF48DD bit0` | ✅ `0xbfc52932 lb 0x5575(v0)`（注意是**有符号 lb**，不是 lbu）、`0xbfc5293e sb 0x4939(v1)`；`0xbfc5295a btst bit1`、`0xbfc52962 btst bit4`、`0xbfc52972 btst bit0`（0xFFFF48DD） |
| §4.5 `0xFFFF493B` 消费者：`0xBFC52954`、`0xBFC53574` | ✅ 精确读点：`0xbfc52954` 是 `addiu v0,18747`（0x493B）载入点，实际 `btst bit1` 在 `0xbfc5295a`；`0xbfc5357a bext bit0`（`0xbfc53574` 为 `addiu 0x493B` 载入点） |
| §4.5 外围表 `0xBFCBB4C8` = `[493A,4939,4860,492F]`；`0xFFFF493C` 出现于 `0xBFCC10E8` / `0xBFCC1248` | ✅ 表逐项一致；`[0xBFCC10E8]=0xFFFF493C`、`[0xBFCC1248]=0xFFFF493C` |
| §4.6 D300 A 挂接点字节：`0x0A7180` 前 10B、`0x0A719A` 前 12B | ✅ 原文件字节：`0A7180` = `cc 20 9b 4c 56 2c 16 c0 c0 10 …`；`0A719A` = `9b 46 56 2c ce 70 16 60 9b 4c 56 22 …` |
| §4.6 4 个 0xFF 洞穴 | ✅ 全部逐字节为 0xFF，长度精确：`0F5A31..0F8000`=9679、`0F8A5E..0FB000`=9634、`0F2394..0F2FF8`=3172、`0FF080..0FFBF8`=2936 |
| §4.6 `0xFFFF4944` 仅在 `0xbfc50ab0` 复位时与 `0xFFFF5565/0xFFFF493D` 一并清零 | ✅ 与 `bfc50ab0` 反汇编一致；**补正（§7）**：`0xbfc526e0` 另有 `sb v0,0(v1)` 把 `u8[0xFFFF5565]` 拷入 `u8[0xFFFF4944]`（`v1` 来自表 `0xBFCBB20C+0x1C` 的栈槽），所以并非唯一写者 |
| §4.6 “`0x0A6F00..0x0A9A00` 无任何 `cmp #4`” | ⚠️ 区间内实际有 2 处 `cmp 0x4,r0`：`0x0A7112`（比较 `0x45624` 字节）与 `0x0A8494`（其上下文）；只是不在 `0x3F81F..0x3F835` 这些状态字节上。引用时应限定为“该区间内 `0x3F81F..0x3F835` 无 cmp #4” |

### 5.2 关键更新：`0xFFFF490F` 有写者（推翻旧“0 写者”结论）

- 旧 §15/§17 的“`0xFFFF490F` 0 写者”是符号执行未穿透**散写表循环**造成的漏报；真实路径：
  - `0xbfc527c0` 是命令回读分发器（入口 `lbu a3,0x5522(a3)` = 回显命令号）；`0xbfc52b3e cmpi a3,0x40; bteqz 0xbfc52a5c`；
  - `0xbfc52a5c..0xbfc52a7e` 对每个 `rx[i]`：`lw v0,0x1060(a3)`（a3 为 `0xBFCC0000 + i*4` 基址）→ `lbu v1,(rxbuf+i)` → `sb v1,0x0(v0)`；
  - 表项 0 为 `0xFFFF490F` → 由命令 `0x40` 的 `rx[0]` 写入。`0xbfc527c0` 正是 33 个两机共有改动函数之一，所以该 scatter handler 也在 2016 批次改动范围内（1.03 仅改了部分分支/字段偏移）。
- 因此 `0xFFFF490F` 的语义是**镜头对命令 `0x40` 响应的第 0 字节**（镜头状态/类型码），不是“B 主控私有模式字节”；D300 A 的等价字段是 `0x3F7F5`（命令 `0x40` rx[0]）。`0xFFFF4944` 仍属机身状态字节（`0xbfc50ab0` 复位清零；另有 `0xbfc526e0` 从 `u8[0xFFFF5565]` 拷贝写入——见 §7.2）。
- 同时注意 D600 `0xbfc527c0` 也包含 `0xC8` 回读分支（新增 4 字节 0xFFFF5575/493A/493B/493C），这与 `0xB6` 轮询循环（`0xbfc53588` 等 [0xFFFF5523] == 0）配套。

### 5.3 新版仍存在/新增的勘误（编号接 §2）

- **E8（中新）`0xEF` `buf[2]` 描述错误**：新版 §4.4 写 `buf[2] = byte[0xFFFF492D]`，实际 `0xbfc51170 lbu v1,0x1(s1); 0xbfc51172 sb v1,0x2(s1)` → **`buf[2] = 旧 buf[1]`**；`0xFFFF492D` 仅参与 `buf[5]`（`lbu a3,(a2); bfins a3,v0,4,2; sb a3,(a2); bclr bit0/bit1`）。另外 `buf[1]` 并未重新从 `0xFFFF5529` 读取，只是保留上一帧（`0xE7` 写入并镜像到 `0x5529`）的值；写“等价于 [0xFFFF5529]”需注明是保留旧值。
- **E9（中新）`0xB6` 两个状态字节写反**：新版 §4.4 写“置 `byte[0xFFFF4525]=9`、`0xFFFF5523 bit0=1`，轮询 `while byte[0xFFFF4525]!=0`”；实际（表 `0xBFCBB32C`：`[0]=5528,[4]=4525,[8]=5523`）：
  - `0xbfc53514 sb 9,0x0(s0)`，`s0=[+8]=0xFFFF5523` → **`[0xFFFF5523]=9`**；
  - `0xbfc53518 bset bit0,0x0(s1)`，`s1=[+4]=0xFFFF4525` → **`0xFFFF4525 bit0=1`**；
  - 循环 `0xbfc53588 lbu v0,0x0(s0); bnez` → **监视 `0xFFFF5523`**，不是 `0xFFFF4525`。
  - 同时表地址笔误：应为 **`0xBFCBB32C`**（`0xBFCC0000-19668`），不是 `0xBFCCB32C`；`0xEF` 表同理应为 **`0xBFCBB014`**（`0xBFCC0000-20460`），不是 `0xBFCCB014`。
- **E10（低）`0xBFC53574` 引用**：`0x493B` 地址载入在 `0xbfc53574`（`addiu v0,18747`），实际 `bext bit0` 在 `0xbfc5357a`；`0xBFC52954` 同理是 `addiu` 载入，实际位测试在 `0xbfc5295a`。
- 新版仍保留 §2 的 E1（`<3`→`>=3`）、E2（`0x2C` 行）、E4（`4DB7`→`4DCF`，虽然 §4.4 行内已写 `4DCF`，§4.2 表仍是 `4DB7`）、E5（bit4 门控→bit6）等旧述；若新版继续迭代，可按本文件 §2/§5 直接逐条替换。


---

## 6. 第三版导出（346→376 行）增量校验：`0xEF` 帧最终核定、BFINS 语义与 `frbox` E2E

> 对象：`D:/download/d300_afp_analysis_export.md`（复核时 346 行；已按本轮核验结果同步为 376 行，备份 `work/D300_AFP_analysis_export_before_sync.md`）。

### 6.1 逐项核对结论（用户提供的新修正）

| 断言 | 核对结果 |
|---|---|
| `buf[2] = buf[1]`（不是 `0xFFFF492D`） | ✅ `0xBFC51170 lbu v1,0x1(s1)` → `0xBFC51172 sb v1,0x2(s1)`（缓冲 `s1 = [0xBFCBB014] = 0xFFFF5528`） |
| `buf[1] = u8[0xFFFF5529]`，由入口 `jal 0xBFC51238` 计算；**该函数是 `0xEA` 构造器而非 `0xE7`** | ✅ `0xBFC51238` 写 `buf[0]=0xEA`、`tx_len=2`、`rx_len=0`，`buf[1]` 取 `{0,2,3}`（`0xBFC512B2/CA/D2` 分支）；`0xFFFF5529` 即 `buffer(0xFFFF5528)+1`，就是 `buf[1]` 本身。D300 A 等价点 `0x0A7202` 已核对：`buf[0]=0xEA, tx=2, rx=0`，`buf[1]`（`0x4562D`）由 `0x0A7244..0x0A725C` 计算（0/2/3）。注：D300 `0x0A7202` 与 D600 `0xBFC51238` 结构相似但指令序列不同，不是字节级复制 |
| `buf[3] = (u8[0xFFFF4DCF] & 4) ? 1 : 2`；`0xFFFF4DCF` 全镜像 0 处大端指针、仅 `0xBFC51192` 一处指令引用 | ✅ `btst bit2 @0xFFFF4DCF`（`0xBFC51198`）`btnez → li v0,1`，否则 `li v0,2`（`0xBFC5119E..A6`）；全镜像 `struct BE u32 0xFFFF4DCF` 命中 **0** 处，指令引用仅 `0xBFC51192 addiu v0,19919` 一处 |
| `buf[4] = u8[0xFFFF492C]`（不是 `0xFFFF4FFF` 本身） | ✅ 但需注明：`0xFFFF492C` 在读取前已被下列两次位更新改写（见下两行）；`0xBFC511A8 lw v0,0x4(s0)`（`[0xBFCBB014+4]=0xFFFF492C`）→ `0xBFC511AA mov32r s2,v0`；`0xBFC51222 movr32 v0,s2`（旧解码 `r18`，GPR18=`s2`）→ `0xBFC51224 lbu v0,0x0(v0)` → `0xBFC51226 sb v0,0x4(s1)` |
| 伴随位更新1：`0xFFFF493E bit2` 由旧 `bit5` 置/清 | ❌ **目标写错**：实际是 **`0xFFFF492C bit2 ← u8[0xFFFF493E] bit5`**。`s8=0xFFFF493E` 时 `0xBFC511B6 btst bit5`；`0xBFC511B8 movfp s2`（`MOVFP r32`：fp←GPR[r32]，r32=18=s2=0xFFFF492C）将 fp 改为 `0xFFFF492C`；随后 `btnez` 时 `0xBFC511C4 bset bit2`，否则 `0xBFC511BE bclr bit2`（目标均为 `0xFFFF492C`） |
| 伴随位更新2：`0xFFFF4FFF bit0` 在 `旧 bit0==0 && 0xBFC4CB10()==1` 时置 1，否则清 0 | ❌ **目标写错**：实际是 **`0xFFFF492C bit0 ← (u8[0xFFFF4FFF] bit0==0 && 0xBFC4CB10()==1)`**。`0xBFC511CC btst bit0 @0xFFFF4FFF`；为 1 → `0xBFC511E6 movfp s2; bclr bit0 @0xFFFF492C`；为 0 → `0xBFC511D2 jal 0xBFC4CB10`，`cmpi 1`（`0xBFC511D8`）不等于 1 → `0xBFC511E6` 清 0，等于 1 → `0xBFC511DE movfp s2; bset bit0 @0xFFFF492C`。**这两次更新会改变 `buf[4]` 的值**（旧表述“并非 buf[4] 自身位域”错误）；`0xFFFF493E`/`0xFFFF4FFF` 在本函数不被改写 |
| `buf[5] = u8[0xFFFF492D]`（`s0+0x0C`）；清 `bit1:0`；位域由 `bfins a3,v0,4,2` 写入；`v0=4/6` 依 `u8[0xFFFF4FFF]` 原值 bit0（`0xBFC511EE movfp s4` 指回 `0xFFFF4FFF`）与 `0xFFFF4828+0xB/0xC` 低4位 | ✅ 源字节/清位/`v0` 选择均一致；但 **位域范围需更正**：TX19A 手册 Appendix B-34（Datasheet p.316）规定 `BFINS ry, rx, bit2, bit1` 的操作为 `ry[bit2:bit1] ← rx[(bit2-bit1):0]`。故 `bfins a3,v0,4,2` 是 **`a3[4:2] ← v0[2:0]`**（3 位域 bits 4..2），**不是 bits 5..4**；写入值就是 `v0` 的低 3 位 `4(100)/6(110)`，之后 `bclr bit0/bit1`（`0xBFC5121E/220`），`bit7:5` 保留原值。`v0` 具体判定：若更新后 `0xFFFF4FFF bit0==1 → v0=4`；否则若 `[0xFFFF4828+0xB]&0xF==0 → v0=6`；否则若 `[0xFFFF4828+0xC]&0xF!=0 → v0=4`；否则 `v0=6` |
| `buf[6] = 0x00` | ✅ `0xBFC5122C li v0,0` → `0xBFC5122E sb v0,0x6(s1)` |

### 6.2 `frbox` `d300-a` E2E 结果的一致性核对（外部动态数据）

- 静态链路全部对得上：`0xF1` 散射循环 `0x0A88CA..0x0A88F4`（`0x0A88CC ldi:8 0xF1`；表 `0x0E6720[7] = 0x0003F7D3`）→ `0x0A8F2A ldi:20 0x3F7D3,r0`、`0x0A8F2E btsth 0x10,@r0`（位掩码 `0x10` = **bit4**，原始字节 `89 10`）→ `bit4=0` 时 `0x0A8F30 beq 0x0A8F52` 直接返回；`bit4=1` 时 `0x0A8F32 ldi:20 0xA719A,r12; call:D @r12` 进入 `0xE7` 构造器。
- 正向预置 `0x4561C=1, 0x3F81C=2, 0x3F0EB=4, 0x3F136=1`：`0xE7` 初值 `0x50`，`bit0=(0x4561C&1 && 0x3F81C&2)=1`、`bit1=(hword[0x3F136]!=0)=1`、`bit5=(0x3F0EB&4)!=0=1` → `0x50|0x01|0x02|0x20 = 0x73`，与动态结果 `0x3F803=0x73, buf=[0xE7,0x73], tx=2, rx=0` 完全一致。
- 负向 `rx[7]=0x00`：`bit4=0`，`0x0A8F2A` 起 3 条指令即 `beq` 到 `0x0A8F52` 返回，不构造帧（保持 `buf=[0,0], tx=0, rx=0, 0x3F803=0`）——与静态分支一致。
- 说明：具体步数（320 步等）与 `entered_0xA719A` 来自外部 `frbox` 运行，本地无该仿真器环境，未独立重跑；地址/表项/位域/结果数值均静态一致。

### 6.3 对导出文件的同步（已完成）

- 已直接更新 `D:/download/d300_afp_analysis_export.md`（376 行）：
  - §2.2/§2.3/§2.5：位域门控统一为 **bit6 (`0x40`)**、`0xD0E2` 映射改为 bit5/4/3→out0/1/2、`0x12F40A` 镜像 bit6；
  - §4.2：标题 2→3 条新增；`0x2C` 行改为 `0x22/0x25/0x27/0x28` 旧命令族说明（`0x2C` 为 `0x28` 的 `rx_len`）；`0xEF` 行门控改 `>=3`、常量改 `0xFFFF4DCF`、`buf[2]=buf[1]`；
  - §4.4：`0xEF` 全帧逐字节重写（含 `0xBFCBB014` 表址、`0xBFC51238=0xEA`、`buf[2]=buf[1]`、`buf[4]=u8[0xFFFF492C]`、`buf[5]` 的 `a3[4:2]←v0[2:0]`、伴随位更新与 D300 默认策略）；`0xB6` 修正状态字节/轮询条件为 `0xFFFF5523`；
  - §4.7：删除旧 `buf[2]=0xFFFF492D`/`buf[4]=0xFFFF4FFF` 误读，保留并复核 `0xFFFF48ED`/`0xF1.rx[7]`/`0x0A8F2A`/`0x0E6720`/`0x0E6788`/`0x0E67F8` 等验证结果；
  - 新增 §4.9（`0xEF` 帧 `buf[0..6]` 最终表 + D300 策略）与 §4.10（`frbox` E2E 正/负向结果）；§5 把“原待办 1/2”标为已完成，后续仅剩默认策略实测与 stub 实现/CRC。
- 产物：`work/D300_AFP_analysis_export_before_sync.md`（同步前备份）、`docs/D300_AFP_analysis_export_latest.md`（同步后存档）。


---

## 7. 第四轮校验（2026-12-18）：发现并修正 `movfp`/`movr32` 解码错误及由此产生的错误结论

### 7.1 解码器 bug

1. **`MOVFP` 操作数错误**（`work/tx19a_dis.py`、`work/tx19a_ext.py`）：
   - 旧代码把 `0x1D` 组 f=8 的 `movfp` 按 3 位 rx（bits 8-10）解码，输出 `movfp a1/a2/a3`。
   - TX19A 手册 Table 4-19：`MOVE fp, r32 — The contents of r32 is copied into fp`。二进制统计显示操作数为 **5 位 r32 = (hw>>5)&0x1F**（bit10 恒为 1；bits 9..5 为 r32），语义为 **`s8(fp) ← GPR[r32]`**。全部 2191 条 `movfp` 的合法值落在 `{t4,t5,t6,t7,s2,s3,s4,s5,s6,t9}` 等 GPR 上。
   - 修正后 `0xEF` 函数内为 `0xBFC511B8/DE/E6 movfp s2`（`s2=0xFFFF492C`）、`0xBFC511EE movfp s4`（`s4=0xFFFF4FFF`）。
2. **`movr32` 第二操作数打印原始 GPR 编号**：旧输出 `r6/r7/r18` 易被误读为独立寄存器或函数参数；实为 GPR 6=`a2`、7=`a3`、18=`s2`。已改为 ABI 名。因此 `0xBFC50FD4 movr32 v0,r6` 实为 `movr32 v0,a2`，即 `0xBFC50FA4` 内重算的 AF-P 门控结果，非外部参数 `r6`。
3. `tx19a_census.py` 同步支持 `movr32 v0,a2` 形式的 ABI 名与 `movfp`（`s8 ← src`）跟踪，并重跑普查（43,050 事件，`d600a_events103.pkl`/`d600a_census8.pkl`）。

### 7.2 由此更正的错误结论

| 错误位置 | 旧表述（错误） | 更正 |
|---|---|---|
| 导出 §4.4/§4.9、本报告 §6.1 | `0xFFFF493E bit2 ← 旧 bit5` | **`0xFFFF492C bit2 ← u8[0xFFFF493E] bit5`**（`0xBFC511B8 movfp s2` 后 `bset/bclr bit2` 目标是 `0xFFFF492C`） |
| 导出 §4.4/§4.9、本报告 §6.1 | `0xFFFF4FFF bit0 ← (旧 bit0==0 && 0xBFC4CB10()==1)` | **`0xFFFF492C bit0 ← (u8[0xFFFF4FFF] bit0==0 && 0xBFC4CB10()==1)`** |
| 导出 §4.4/§4.9、本报告 §6.1 | “并非 buf[4] 自身位域 / 非 buf[4] 位域” | 两次位更新就在 **`0xFFFF492C`**（`buf[4]` 源字节）上；`buf[4] = 修改后的 u8[0xFFFF492C]` |
| 导出 §4.4/§4.7 | `0xFFFF4FFF` 是“构造中更新 bit0 的状态字节” | `0xFFFF4FFF` 与 `0xFFFF493E` 在 `0xEF` 中**只读**；`0xFFFF4FFF.bit0` 仅用于判定 `buf[5]` 的 `v0=4/6` |
| 导出 §4.4、本报告 §2 E3 | `0xBFC50FD4 movr32 v0,r6`；“r6==1 走 0xC8” | 实为 `movr32 v0,a2`（GPR6=`a2`），即函数内重算的 AF-P 门控；`a2==1 → 0xC8`，否则 `0xC2` |
| 导出 §4.4 | `0xBFC53574`/`0xBFC52954` “判 bit0 / bit1/bit4” | 这两处是 `addiu v0,18747`（0x493B）载入点；实际位测试在 `0xBFC5357A bext bit0`、`0xBFC5295A btst bit1`、`0xBFC52962 btst bit4` |
| 本报告 §3.2/§5、D600A 报告 §15/§17 | “`0xFFFF4944` 仅 `0xbfc50ab0` 写/清零” | 修正 `movfp` 跟踪后普查显示 2 个写者：`0xbfc50ab0`（复位清零）与 **`0xbfc526e0 sb`（将 `u8[0xFFFF5565]` 拷入 `u8[0xFFFF4944]`，表 `0xBFCBB20C+0x1C`）**；`0xbfc52590` 的门控比较 `u8[0xFFFF5565]==4` 而非 4944 |
| 导出 §4.8/§5、本报告早前段 | “CRC-16/CCITT-FALSE (0x4F36) valid=True” | 实际算法为 `binascii.crc_hqx(data[:-2],0)` = **CRC-16/XMODEM**（poly 0x1021, init 0）；CCITT-FALSE 为 init 0xFFFF，对本文件算得 0x253C 不匹配。值 0x4F36 与校验结果本身正确 |
| 本报告 §3.1 | EA 构造器条件“`0xFFFF4FFF` bit3” | 应为 **`0xFFFF493D` bit3**（表 `0xBFCBB028+0x10 = 0xFFFF493D`；`0xBFC51292 lw v0,0x10(a2)`） |

### 7.3 再次复核通过（未变）

- `0xEF` 帧：`buf[0]=0xEF`、`buf[1]=u8[0xFFFF5529]`（由 `0xBFC51238` 的 `0xEA` 构造器写入）、`buf[2]=buf[1]`、`buf[3]=(u8[0xFFFF4DCF]&4)?1:2`、`buf[6]=0`。
- `buf[5]=0xFFFF492D` 经 `bfins a3,v0,4,2`：TX19A 手册 Table 4-19 原文 `A bit field indicated by [(bit2 – bit1):0] in rx is copied into a location indicated by (bit2:bit1) in ry` → `a3[4:2] ← v0[2:0]`，随后 `bclr bit0/bit1`，`bit7:5` 保留。
- D300 A：`0x0A7202`（EA：buf[0]=EA,tx=2,rx=0，buf[1]∈{0,2,3} 写 `0x4562D`）；`0x0A8F2E btsth 0x10`（原始字节 `89 10`，bit4）→ `beq 0x0A8F52`；`0x0A719A` E7 用 `0x50` 初值 + `(0x4561C&1 && 0x3F81C&2)` bit0 + `(u16[0x3F136]!=0)` bit1 + `(0x3F0EB&4)` bit5 = `0x73`；
- 表：D600 `0xBFCC1060/107C/109C/10CC/10E8/10EC`、D300 `0x0E66B4/66D0/66F0/6720/6788/67F8`、`0xBFCBB014/BFCBB028/BFCBB32C/BFCBB4C8` 逐项一致；`0xBFC53500` 轮询 `[0xFFFF5523]!=0`、写 `[0xFFFF5523]=9`、`0xFFFF4525 bit0=1` 一致；`0xFFFF490F = 0x40.rx[0]`（`0xBFCC1060[0]`）与 D300 `0x3F7F5`（`0x0E66B4[0]`）一致。

### 7.4 涉及文件

- `work/tx19a_dis.py`、`work/tx19a_ext.py`、`work/tx19a_census.py`（解码/跟踪修正）
- `work/d600a_dis103.pkl`、`work/d600a_dis102.pkl`、`work/d600a_events103.pkl`、`work/d600a_census8.pkl`（按修正解码重建）
- `D:/download/d300_afp_analysis_export.md`（已按上述同步，378 行）
- `D600A_image_analysis.md`（§17.2/§17.4 修订 + §19 记录）
