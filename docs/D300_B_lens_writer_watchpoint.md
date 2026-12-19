# D300 B 镜头信息 `0x9F58D105` 写入路径：frbox watchpoint 定位报告

> 日期：2026-12-19
> 对象：`B3000111.bin`（D300 B，FR，BASE `0x40000`，7 MiB）
> 工具：`tools/d300b_lens_watch_verify.py`（frbox `d300-b`，只读 ROM，不修改 B 镜像）
> 结果：`data/d300b_lens_watch_results.json`（8/8 PASS）

---

## 1. 结论（先看）

1. **`0x9F58D105..0x9F58D123` 不是 B 侧某段代码直接 `stb` 填充，而是经 A↔B 同步表 `id=0x26` 由通用同步接收器写入**：
   - 表 2 `0x1BC020` 索引 38 = `0x1BC280`：`(ram_addr=0x9F58D105, len=0x1E, flag=0, on_update=0x12F40A)`；
   - 表 1 `0x1CA778` 索引 37 = `0x1CA934`：`(id=0x26, ram_addr=0x9F58D105, len=0x1E)`。
2. **调用链（从任务入口到写点）**：

```
任务表项 0x54C7C (task id=5, entry=0x12DFAE, stack=0x9F8036A4, TCB=0x68000218, 0x00060005)
  0x12DFAE  (Task 5 handler)
    ├─ 0x12DFD0  call 0x12E1EC  选择同步槽: 0x9F58DA84=0x26 → 0x1BC020+0x26*0x10 = 0x1BC280
    │                           → ST 0x9F58D858 = 0x1BC280  @PC 0x12E274
    ├─ 0x12DFE0  call 0x12E326  检查 entry+8 flag=0 → 0x9F58DA86=8 @0x12E37C,
    │                           0x9F58DA7C += 0x9F58DA81 @0x12E38A
    ├─ 0x12DFF0  call 0x12E412  writer（r4=0x9F58DA80 len, r5=0x9F58D858 desc, r6=0x9F58D87C buf）
    │                           → 0x12E45A `_stb r12,@(r13,r0)` 逆序写 0x9F58D123..0x9F58D105
    └─ 0x12DFFE  call 0x12E674  post/callback → 0x12E6F0 call 0x12F40A
                                 → 0x12F416 读 0x9F58D105，bit6 镜像到 0x9F58D874
```

3. **写点唯一**：线性扫描全 B 镜像，直接 `call rel12` 到 `0x12E412` 仅 `0x12DFF0` 一处（`0x12DFD0→0x12E1EC`、`0x12DFE0→0x12E326`、`0x12DFFE→0x12E674` 也均为唯一调用点）。
4. **对 AF-P 移植的含义**：B 侧镜头结构的输入是 **30 字节同步包（id 0x26）** 经通用 writer 落到 `0x9F58D105`；要让 D300 把 AF-P DX 判为可用，应优先改 **同步包生成/发送侧（A 或 B 源端）＋ `0x1BC280` 目标结构消费/分类**，而不是在 `0x12E412` 通用 writer 里硬编码镜头类型。当前阶段只做只读定位，未修改 B 镜像。

---

## 2. 表项与描述符（动态/静态核实）

| 项 | 地址 | 内容 |
|---|---|---|
| 任务表条目 | `0x54C7C..0x54C97` | `0x40000000, 0x0012DFAE, 0x9F8036A4, 0x00000000, 0x68000218, 0x00060005`（`0x00060005` = 优先级/任务号，任务 id=5） |
| 同步描述符（id 0x26） | `0x1BC280` | `ram_addr=0x9F58D105, len=0x1E, flag=0, on_update=0x0012F40A` |
| 同步表 1 条目 37 | `0x1CA934` | `id=0x26, ram_addr=0x9F58D105, len=0x1E` |
| 当前描述符指针 | `0x9F58D858` | 写入者 `0x12E1EC` @PC `0x12E274`（**唯一** ST） |
| 运行时槽位游标 | `0x9F58DA7C/7D/7F/81/82/83/84/86` | `0x12E1EC` 选槽（读 `DA83` 当前/`DA84` 下一槽）；`0x12E412` 取长度/指针；`0x12E326` 更新计数 |

---

## 3. frbox watchpoint 验证（8/8 PASS）

脚本：`python tools/d300b_lens_watch_verify.py`（默认加载 `--frbox` 下的 `frbox.machine.create('d300-b')`，使用 `bus.watch` 监视 `0x9F58D105/0x9F58D106`，记录 `access_log` 的读写 PC 与 `all_writes`）。

| 用例 | 输入/操作 | 结果 |
|---|---|---|
| `descriptor_0x1BC280_id26` | 读 ROM `0x1BC280` | `ram_addr=0x9F58D105 len=0x1E flag=0 on_update=0x0012F40A` ✓ |
| `sync_table_0x1CA934_id26` | 读 ROM `0x1CA934` | `id=0x26, ram_addr=0x9F58D105, len=0x1E` ✓ |
| `task5_entry_0x54C7C` | 读 ROM 任务表项 | `entry=0x12DFAE, stack=0x9F8036A4, TCB=0x68000218, id=0x00060005` ✓ |
| `handler_call_sites` | 解码 4 个调用点 `call rel12` | `0x12DFD0→0x12E1EC, 0x12DFE0→0x12E326, 0x12DFF0→0x12E412, 0x12DFFE→0x12E674` ✓ |
| `selector_0x12E1EC` | `DA83=0, DA84=0x26`，调用 `0x12E1EC` | 61 步；watch 写 `0x9F58D858=0x1BC280 @PC 0x12E274`；`DA7C/DA82/DA84=0x26` ✓ |
| `writer_0x12E412_watch` | 预置 `D858=0x1BC280, DA80=0x1E, D87C=0xA0..0xBD`，调用 `0x12E412` | 143 步；30 次 1B 写全部 `@PC 0x12E45A`，地址逆序 `0x9F58D123→0x9F58D105`；`0x9F58D105` 命中的 watch 为 `W 0x9F58D105←0xA0 @0x12E45A` ✓ |
| `handler_chain_0x12DFF0_to_0x12F40A` | 从调用点 `0x12DFF0` 起跑（等价 Task5 已选好槽后的路径），watch `0x9F58D105/106` | 194 步到 `0x12E000`；命中 `0x12DFF0, 0x12E412, 0x12E45A(写), 0x12DFF4, 0x12DFFE, 0x12E674, 0x12E6F0, 0x12F40A, 0x12F416(读 0x9F58D105)`；最终 30 字节 = payload ✓ |
| `gate_0x12E326_slot_updates` | 先 `0x12E1EC` 选槽，再调用 `0x12E326`（flag=0） | 60 步；`0x9F58DA86=8 @0x12E37C`、`0x9F58DA7C += DA81 → 0x26 @0x12E38A` ✓ |

watch 原始命中（`handler_chain_0x12DFF0_to_0x12F40A`）：

```
W 0x9F58D106 <- 0xA1 @PC 0x12E45A   (writer 逆序拷贝首个命中是 +1 地址)
W 0x9F58D105 <- 0xA0 @PC 0x12E45A   (最后写回基址)
R 0x9F58D105 -> 0xA0 @PC 0x12F416   (0x12F40A 读 bit6)
```

---

## 4. writer / 回调机制细节

### 4.1 `0x12E412`（通用同步接收拷贝）

- 入口参数：`r4=0x9F58DA80`（本次同步长度字节）、`r5=0x9F58D858`（当前描述符指针指针）、`r6=0x9F58D87C`（RX 暂存）。
- 取描述符 `P = *0x9F58D858`（本路径 `P=0x1BC280`），读 `flag = *(u32*)(P+8)`：
  - **flag==0**：`len = *(u32*)(P+4)=0x1E`；把 `*[0x9F58DA80]` 与 `len` 比较/写入；目标 `dst = *(u32*)P = 0x9F58D105`；循环把 `r6` 缓冲逐字节写到 `dst`（`0x12E452..0x12E45A`，实际是 `r13` 递减、`stb r12,@(r13,r0)` 的逆序拷贝），写点 **`0x12E45A`**。
  - flag==1：直接返回（`0x12E48A` 附近）；
  - 其他：走 `0x9F58DA82/0x9F58D08C` 另一缓冲分支（`0x12E45E..`）。
- 因此 `0x9F58D105` 的写入是 **表驱动的 `dst` 间接写**，静态字面量分析只看到 `0x9F58D105` 作为描述符数据（`0x1BC280`），看不到直接 `stb`。

### 4.2 `0x12E674` / `0x12F40A`（回读后处理与回调）

- `0x12E674`：以 `slot=*0x9F58DA82` 索引 `0x9F58D508 + slot*0xC` 的同步对象，检查 `bit7`/`bit6` 后调用 `0x12F40A`（`0x12E6F0 call @r12`）。
- `0x12F40A`：读 `0x9F58D105`（`0x12F416`），抽 `bit6`（`lsl2 0x19; lsr2 0x1f`）与 `0x9F58D874 & 1` 比较；不同则置 `0x9F58DEE4=1`，并按 bit6 置/清 `0x9F58D874`，最后 `0x9F58DEBC |= 4`。
- 说明：**`bit6` 是 B 侧镜头信息的有效性位**；当前 `on_update` 只镜像 bit6，不参与 AF-P 类型判定。若要支持 AF-P，需要新的判定位/分类逻辑在此同步链之后接入。

---

## 5. 未做与边界

- 为保持只读验证，**未修改任何 B3000111.bin 字节**；`0x12DFAE` 完整任务从入口会先做 `0x12E006/0x12E0F8/0x12E162` 的串口/系统初始化，并依赖 `int 0x40` 服务 -170（frbox 无该服务实现，返回 0 会使 `0x12E326` 走失败/无返回分支），因此动态验证采用：
  1. `0x12E1EC` 选槽；
  2. `0x12DFF0` 起的 writer→post→callback 真实代码链；
  3. `0x12E326` 单独调用验证槽位计数更新。
- 尚未定位 **同步包 id 0x26 的源端 30 字节由 A/B 哪一方生成**（A 侧发往 B 的同步源或 B 侧本地构造）；下一步应从 `0x12E1EC` 的发送/接收状态机 `0x12E0F8/0x12E162` 与 `0x12E02x..` 串口收包路径反查。
- 未在真机验证；`0x12E412` 的 `flag=1/其他` 分支与 `0x9F58DA80` 长度边界未全路径仿真（本次只覆盖 flag=0 的 id 0x26 路径）。
