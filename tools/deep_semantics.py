#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""D600 1.03 核心变更函数语义提取:
  - 完整指令流(1.03) + 1.02 对应函数指令级 diff(插入块上下文)
  - 常量/RAM 地址/调用目标统计
  - 区间内调用者/被调用者关系
输出: se_semantics_out.txt, se_funcs/<name>.txt
"""
import os, re, sys
from difflib import SequenceMatcher

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, 'se_semantics_out.txt')
FDIR = os.path.join(HERE, 'se_funcs')
os.makedirs(FDIR, exist_ok=True)

def parse_disas(fn):
    ins = []
    with open(fn, 'r', encoding='utf-8', errors='replace') as f:
        for l in f:
            m = re.match(r'^([0-9a-f]{6,8})  (.*?)\s+len=(\d+)\s*$', l.rstrip('\n'))
            if not m:
                continue
            txt = m.group(2).strip()
            ins.append(dict(addr=int(m.group(1), 16), txt=txt, len=int(m.group(3)),
                            delay=txt.startswith('_'),
                            mn=txt.lstrip('_').split()[0] if txt.strip() else ''))
    return ins

def get_range(ins, s, e):
    return [x for x in ins if s <= x['addr'] < e]

d103 = parse_disas(os.path.join(HERE, 'd600_afp_cluster.txt'))
d102 = parse_disas(os.path.join(HERE, 'd600_102_cluster.txt'))
d300 = parse_disas(os.path.join(HERE, 'd300_cluster.txt'))

# 核心函数 (1.03 起止, 1.02 对应起止, 类型)
CORE = [
    ('MOD_1701a8', 0x1701a8, 0x17084e, 0x170148, 0x1707c8),
    ('MOD_173f62', 0x173f62, 0x17435c, 0x173edc, 0x174238),
    ('NEW_17435c', 0x17435c, 0x17441a, None, None),
    ('MOD_174784', 0x174784, 0x1748ee, 0x1745a2, 0x174706),
    ('NEW_1752c4', 0x1752c4, 0x1753ec, None, None),
    ('NEW_1753ec', 0x1753ec, 0x1758ae, None, None),
    ('MOD_1767e2', 0x1767e2, 0x17696e, 0x176010, 0x17618c),
    ('MOD_176a76', 0x176a76, 0x176b56, 0x175f1e, 0x176010),
]

# 规范化指令(去地址) 用于 diff
def norm(txt):
    t = txt.lstrip('_')
    # 归一化分支目标, 便于对齐
    t = re.sub(r'\b0x00[0-9a-f]{6}\b', '0xADDR', t)
    return t

def call_targets(ins):
    """找 ldi:32 0xXXXX,r12 后跟 call @r12 / call:D @r12 的调用目标"""
    res = []
    for i, x in enumerate(ins):
        m = re.match(r'call:D? @r12', x['txt'].lstrip('_'))
        if m:
            # 往前找最近 1 条 ldi:32 ...,r12
            for j in range(i-1, max(-1, i-4), -1):
                m2 = re.match(r'ldi:32 0x([0-9a-f]+),r12', ins[j]['txt'].lstrip('_'))
                if m2:
                    res.append((x['addr'], int(m2.group(1), 16)))
                    break
    return res

def consts(ins):
    """提取 ldi 常量 + RAM 地址"""
    ldi = []
    ram = []
    for x in ins:
        t = x['txt'].lstrip('_')
        m = re.match(r'ldi(?::(\d+))? 0x([0-9a-f]+),(r\d+)', t)
        if m:
            v = int(m.group(2), 16)
            w = int(m.group(1)) if m.group(1) else 8
            ldi.append((x['addr'], w, v, m.group(3)))
            if 0x60000000 <= v < 0x70000000:
                ram.append((x['addr'], v))
    return ldi, ram

def fmt_ins(x, mark=''):
    return f"{x['addr']:08x}  {'_' if x['delay'] else ' '}{x['txt']:<34} {mark}"

# 全部函数索引: 找区间内所有 'st rp,@-r15'/序言 起点太麻烦, 直接用块表
chunks = []
with open(os.path.join(HERE, 'd600_103_chunks.tsv'), encoding='utf-8') as f:
    hdr = f.readline()
    for l in f:
        p = l.rstrip('\n').split('\t')
        chunks.append(dict(status=p[0], s=int(p[1],16), e=int(p[2],16), ins=int(p[4]),
                           old_s=int(p[5],16) if p[5] else None, old_e=int(p[6],16) if p[6] else None))

# 调用关系: 区间内所有 call @r12 的目标
def build_calls(ins):
    calls = []
    for a, t in call_targets(ins):
        calls.append((a, t))
    return calls

calls103 = build_calls(d103)

# 被调用目标汇总(全局, 按目标统计)
unique_tgts = {}
for a, t in calls103:
    unique_tgts.setdefault(t, []).append(a)

lines = []
def W(s=''):
    lines.append(s)

W(f"# D600 1.03 cluster 0x170000-0x178000: {len(d103)} insns, {len(chunks)} chunks")
W(f"# 全局 ldi:32->r12 call 目标: {len(unique_tgts)} 个")
# 8 个核心函数调用者(区间内)
core_ranges = [(n, s, e) for n, s, e, os_, oe_ in CORE]
W("\n=== 谁调用了核心函数(区间内) ===")
for name, s, e, *_ in CORE:
    callers = []
    for ca, ct in calls103:
        if s <= ct < e:
            # 找包含 ca 的块
            ch = next((c for c in chunks if c['s'] <= ca < c['e']), None)
            callers.append((ca, ch['s'] if ch else None, ch['status'] if ch else '?'))
    W(f"{name} @0x{s:x}: {len(callers)} 处调用 -> {['%x(caller chunk %x %s)'%(a, cs if cs else 0, st) for a,cs,st in callers]}")

# 核心函数调用目标
W("\n=== 核心函数调用目标(解析是否在区间有函数体) ===")
chunk_starts = {c['s']: c for c in chunks}
for name, s, e, os_, oe_ in CORE:
    body = get_range(d103, s, e)
    cts = call_targets(body)
    W(f"\n-- {name} @0x{s:x}-0x{e:x} ({len(body)} insns) calls={len(cts)}")
    for ca, ct in cts:
        inside = next((c for c in chunks if c['s'] <= ct < c['e']), None)
        desc = f"-> chunk {inside['s']:#x} [{inside['status']}] ({inside['ins']}i)" if inside else "-> OUTSIDE range"
        W(f"   {ca:08x}: call {ct:08x}  {desc}")

# 每个核心函数详细输出
def dump_func(name, new_s, new_e, old_s, old_e):
    body = get_range(d103, new_s, new_e)
    fn = os.path.join(FDIR, name + '.txt')
    out = []
    out.append(f"# {name}  1.03: {new_s:#x}-{new_e:#x}  n={len(body)}")
    if old_s is not None:
        old = get_range(d102, old_s, old_e)
        out.append(f"# 1.02: {old_s:#x}-{old_e:#x}  n={len(old)}")
        # diff by norm
        a = [norm(x['txt']) for x in old]
        b = [norm(x['txt']) for x in body]
        sm = SequenceMatcher(None, a, b, autojunk=False)
        ops = sm.get_opcodes()
        # 输出 unified 形式: equal 合并上下文(等长<=3 行直接打印, 大段折叠), insert/replace 全打
        out.append("\n===== DIFF (1.02 old -> 1.03 new, 指令文本归一化后) =====")
        n_eq_skip = 0
        for tag, i1, i2, j1, j2 in ops:
            if tag == 'equal':
                # 只打印插入点前后各 2 条上下文
                n = i2 - i1
                if n <= 6:
                    for k in range(n):
                        out.append(f"  = {old[i1+k]['addr']:08x} | {body[j1+k]['addr']:08x}  {old[i1+k]['txt']}")
                else:
                    for k in range(min(2, n)):
                        out.append(f"  = {old[i1+k]['addr']:08x} | {body[j1+k]['addr']:08x}  {old[i1+k]['txt']}")
                    out.append(f"  ... ({n-4} equal insns skipped) ...")
                    for k in range(n-2, n):
                        out.append(f"  = {old[i1+k]['addr']:08x} | {body[j1+k]['addr']:08x}  {old[i1+k]['txt']}")
            else:
                out.append(f"  --- {tag}: old[{i1}:{i2}] -> new[{j1}:{j2}] ---")
                for k in range(i1, i2):
                    out.append(f"  - {old[k]['addr']:08x} |            {old[k]['txt']}")
                for k in range(j1, j2):
                    out.append(f"  +           | {body[k]['addr']:08x}  {body[k]['txt']}")
    else:
        out.append("\n===== FULL 1.03 =====")
    out.append("\n===== 1.03 全文 =====")
    for x in body:
        out.append(fmt_ins(x))
    # 常量统计
    ldi, ram = consts(body)
    out.append("\n===== 32-bit 常量(去重) =====")
    seen = {}
    for a, w, v, r in ldi:
        if w >= 20:
            seen.setdefault(v, []).append(a)
    for v in sorted(seen):
        tag = 'RAM' if 0x60000000 <= v < 0x70000000 else ('FLASH/ADDR' if 0x100000 <= v < 0x800000 else '')
        out.append(f"  0x{v:08x} x{len(seen[v])}  {tag}  @{','.join('%x'%a for a in seen[v][:6])}")
    out.append("\n===== RAM/MMIO 地址 =====")
    rseen = {}
    for a, v in ram:
        rseen.setdefault(v, []).append(a)
    for v in sorted(rseen):
        out.append(f"  0x{v:08x} x{len(rseen[v])}  @{','.join('%x'%a for a in rseen[v][:8])}")
    with open(fn, 'w', encoding='utf-8') as f:
        f.write('\n'.join(out))
    # 摘要行
    W(f"\n### {name}: 1.03 {new_s:#x}-{new_e:#x} n={len(body)}" +
      (f" (1.02 {old_s:#x}-{old_e:#x} n={len(get_range(d102, old_s, old_e))})" if old_s else ""))
    W("  RAM: " + ', '.join(f"{v:#010x}(x{len(a)})" for v, a in sorted(rseen.items())))
    W("  calls: " + ', '.join(f"{ct:#x}" for ca, ct in call_targets(body)))
    # 小常量(非地址) 统计
    small = {}
    for a, w, v, r in ldi:
        if v < 0x10000:
            small.setdefault(v, 0)
            small[v] += 1
    W("  small ldi: " + ', '.join(f"{v:#x}x{c}" for v, c in sorted(small.items())))

for name, s, e, os_, oe_ in CORE:
    dump_func(name, s, e, os_, oe_)

with open(OUT, 'w', encoding='utf-8') as f:
    f.write('\n'.join(lines))
print('\n'.join(lines))
print(f"\n[written] {OUT}\n[written] {FDIR}/*.txt")
