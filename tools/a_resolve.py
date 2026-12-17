# -*- coding: utf-8 -*-
"""Resolve 'LUI-like addiu rX,-N' + addiu/store patterns in Ghidra MIPS16 dumps (TX19A).
Rule discovered empirically:
  - 4-byte `addiu rX,-0xNNNN` is actually LUI rX, 0xNNNN (upper half) in these binaries;
  - if followed by `addiu rX,+/-0xMMMM` and same reg -> LUI+ADDIU pair -> addr = (NNNN<<16)+signed(MMMM);
  - if followed by mem op `... 0xOFF(rX)` -> addr = (NNNN<<16) + OFF
Outputs resolved global/RAM addresses per function.
"""
import re, sys, os, glob, collections

G = 'D:/Documents/Workbuddy/gh/out/'
FILES = ['m16_d600_09_20.txt', 'm16_d600_20_5c.txt', 'm16_d600_5c_80.txt', 'm16_d600_80_b8.txt']
LINE = re.compile(r'^([0-9a-f]{8})\s+([0-9a-f]+)\s+(.*)$')
NEGLDI = re.compile(r'^addiu\s+(r?\w+),-(0x[0-9a-f]+)$')
LDI = re.compile(r'^addiu\s+(\w+),(-?0x[0-9a-f]+)$')
MEMOP = re.compile(r'(-?0x[0-9a-f]+)\((\w+)\)')

def load():
    ins = []
    for f in FILES:
        for ln in open(G + f, encoding='utf-8', errors='replace'):
            m = LINE.match(ln.rstrip('\n'))
            if not m: continue
            a = int(m.group(1), 16); hx = m.group(2); t = m.group(3).strip()
            ins.append((a, hx, t))
    ins.sort()
    return ins

def s16(v):
    v &= 0xFFFF
    return v - 0x10000 if v >= 0x8000 else v

def main():
    ins = load()
    target = set(sys.argv[1:])
    # function boundaries by save / jrc ra
    n = len(ins)
    funcs = []
    cur = None
    for i, (a, h, t) in enumerate(ins):
        if t.startswith('save '):
            cur = [a, None, i]
        if cur is not None and t.startswith('jrc ra'):
            cur[1] = a + 2; cur[2] = (cur[2], i + 1)
            funcs.append(tuple(cur)); cur = None
    out = {}
    for s, e, (i0, i1) in funcs:
        if target and f'{s:#x}' not in target and hex(s) not in target: continue
        acc = collections.Counter()
        i = i0
        while i < i1:
            a, hx, t = ins[i]
            m = NEGLDI.match(t)
            if m:
                reg = m.group(1)
                n1 = (-int(m.group(2), 16)) & 0xffff
                # pair?
                if i + 1 < i1:
                    m2 = LDI.match(ins[i+1][2])
                    if m2 and m2.group(1) == reg:
                        v2 = int(m2.group(2), 16)
                        addr = ((n1 << 16) + s16(v2)) & 0xffffffff
                        acc[addr] += 1
                        # also check next mem use
                        if i + 2 < i1:
                            mm = MEMOP.search(ins[i+2][2])
                            if mm and mm.group(2) == reg:
                                acc[(addr + s16(int(mm.group(1), 16))) & 0xffffffff] += 0  # don't double count
                        i += 2
                        continue
                # single: LUI base; check immediate next mem op
                if i + 1 < i1:
                    mm = MEMOP.search(ins[i+1][2])
                    if mm and mm.group(2) == reg:
                        off = int(mm.group(1), 16)
                        if off < 0x8000:
                            addr = ((n1 << 16) + off) & 0xffffffff
                            acc[addr] += 1
                            i += 2
                            continue
                # unresolved single base
                acc[(n1 << 16)] += 1
                i += 1
                continue
            i += 1
        addrs = sorted(acc)
        out[s] = addrs
    for s, addrs in out.items():
        print(f'== func {s:#x}: {len(addrs)} addr')
        for x in addrs:
            tag = ''
            if 0xffff0000 <= x <= 0xffffffff: tag = 'RAM'
            elif 0xbfc00000 <= x < 0xbfd00000: tag = f'IMG+{x-0xbfc00000:#x}'
            print(f'   {x:#010x} {tag}')

if __name__ == '__main__':
    main()
