# -*- coding: utf-8 -*-
"""TX19A MIPS16 mini symbolic executor to recover global/RAM addresses.
Rules (empirically verified against startup code and ROM pointer tables):
  - 4-byte `addiu rX, imm` is LUI rX, imm16 (high half) when it is the first of
    a LUI+ADDIU pair, or is followed by a memory op using rX (base = imm16<<16).
  - `addiu rX, imm2` right after such a LUI is a real ADDIU (signed 16-bit).
  - `move rD, rS` propagates the value.
Outputs: reads/writes per function for interesting RAM addresses.
"""
import re, sys, os, collections

G = 'D:/Documents/Workbuddy/gh/out/'
LINE = re.compile(r'^([0-9a-f]{8})\s+([0-9a-f]+)\s+(.*)$')
ADDIU = re.compile(r'^addiu\s+(\w+),(-?0x[0-9a-f]+)$')
MOVE = re.compile(r'^move\s+(\w+),(\w+)$')
MEM = re.compile(r'(-?0x[0-9a-f]+)\((\w+)\)')
LOAD = {'lb', 'lbu', 'lh', 'lhu', 'lw', 'ld'}
STORE = {'sb', 'sh', 'sw', 'stb', 'sth', 'stw'}
NO_DST = {'beq', 'bne', 'bteqz', 'btnez', 'beqz', 'bnez', 'b', 'bra', 'jal', 'jrc', 'ret', 'cmp', 'cmpi', 'slt', 'slti', 'sltiu', 'btst', 'btsth', 'btstl', 'jmp'}

def s16(v):
    v &= 0xffff
    return v - 0x10000 if v >= 0x8000 else v

def load(files):
    ins = []
    for f in files:
        for ln in open(G + f, encoding='utf-8', errors='replace'):
            m = LINE.match(ln.rstrip('\n'))
            if not m: continue
            a = int(m.group(1), 16); hx = m.group(2); t = m.group(3).strip()
            ins.append((a, len(hx) == 8, t))
    return ins

def get_funcs(ins):
    fs = []; cur = None
    for i, (a, l4, t) in enumerate(ins):
        if t.startswith('save '): cur = i
        if cur is not None and t.startswith('jrc ra'):
            fs.append((cur, i + 1)); cur = None
    return fs

def exec_func(ins, i0, i1, acc):
    reg = {}   # reg -> value (int) or None(unknown)
    i = i0
    def set_reg(r, v):
        reg[r] = v
    while i < i1:
        a, l4, t = ins[i]
        tt = t.lstrip('_')
        parts = tt.replace(',', ' ').split()
        op = parts[0] if parts else ''
        m = ADDIU.match(tt)
        if m and l4:
            r = m.group(1); imm = int(m.group(2), 16); u = imm & 0xffff
            # look ahead
            if i + 1 < i1:
                t2 = ins[i+1][2].lstrip('_')
                m2 = ADDIU.match(t2)
                if m2 and m2.group(1) == r and ins[i+1][1]:
                    v2 = int(m2.group(2), 16)
                    addr = ((u << 16) + s16(v2)) & 0xffffffff
                    set_reg(r, addr)
                    i += 2
                    continue
                mm = MEM.search(t2)
                if mm and mm.group(2) == r:
                    off = int(mm.group(1), 16)
                    op2 = t2.split()[0]
                    if 0 <= off < 0x8000:
                        addr = ((u << 16) + off) & 0xffffffff
                        if op2 in STORE: acc[addr][1] += 1; acc[addr][3].add(-1)
                        elif op2 in LOAD: acc[addr][0] += 1
                        set_reg(r, None)
                        i += 2
                        continue
            set_reg(r, None)  # unknown effect
            i += 1
            continue
        # memory op directly using known base
        mm = MEM.search(tt)
        if mm and op in LOAD | STORE:
            base = mm.group(2); off = int(mm.group(1), 16)
            if base in reg and reg[base] is not None and 0 <= off < 0x8000:
                addr = (reg[base] + off) & 0xffffffff
                if op in STORE: acc[addr][1] += 1
                else: acc[addr][0] += 1
            # dst reg clobber / unknown
            if op in LOAD:
                dst = parts[1] if len(parts) > 1 else None
                if dst: set_reg(dst, None)
            i += 1
            continue
        mv = MOVE.match(tt)
        if mv:
            d, s = mv.group(1), mv.group(2)
            set_reg(d, reg.get(s))
            i += 1; continue
        # generic clobber: first operand is destination for most ALU/memory ops
        if op not in NO_DST and parts and len(parts) > 1:
            d = parts[1]
            if d in ('sp',): pass
            else: set_reg(d, None)
        i += 1
    return acc

def run(files, targets=None):
    ins = load(files)
    fs = get_funcs(ins)
    allacc = {}
    for i0, i1 in fs:
        acc = collections.defaultdict(lambda: [0, 0, 0, set()])
        exec_func(ins, i0, i1, acc)
        s = ins[i0][0]
        for addr, (r, w, _, _) in acc.items():
            if targets is None or addr in targets:
                allacc.setdefault(addr, {'r': [], 'w': []})
                if r: allacc[addr]['r'].append((s, r))
                if w: allacc[addr]['w'].append((s, w))
    return allacc

if __name__ == '__main__':
    files = ['m16_d600_09_20.txt', 'm16_d600_20_5c.txt', 'm16_d600_5c_80.txt', 'm16_d600_80_b8.txt']
    if len(sys.argv) > 1 and sys.argv[1] == '--old':
        files = ['m16_old_09_1f.txt', 'm16_d600old_1f_5b.txt', 'm16_old_5b_80.txt', 'm16_old_80_b8.txt']
    targ = [int(x, 16) for x in sys.argv[1:] if x.startswith('0x')] or None
    res = run(files, set(targ) if targ else None)
    for addr in sorted(res):
        v = res[addr]
        if targ and addr not in targ: continue
        print(f'{addr:#010x}: reads={sum(n for _, n in v["r"])} funcs={[hex(f) for f, n in v["r"]][:12]}')
        print(f'            writes={sum(n for _, n in v["w"])} funcs={[hex(f) for f, n in v["w"]][:12]}')
