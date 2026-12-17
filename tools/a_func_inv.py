# -*- coding: utf-8 -*-
"""function inventory of changed functions for a MIPS16 A-mirror patch.
usage: python a_func_inv.py <patch.bsdiff> <base_hex> <txt> [<txt> ...] -- [--tsv out.tsv]
Splits disassembly into functions by 'save ...' prologue / 'jrc ra' epilogue; reports functions containing bsdiff insert blocks.
"""
import sys, re, os, pickle
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bsdiff_analyze import parse

INS_RE = re.compile(r'^([0-9a-f]{8})\s+([0-9a-f]+)\s+(.*)$')

def ins_segs_from_patch(path, base):
    ctrls, diff, extra, newsize = parse(open(path, 'rb').read())
    oldpos = newpos = dp = ep = 0
    ins = []
    for x, y, z in ctrls:
        if x: dp += x; oldpos += x; newpos += x
        if y:
            ins.append((newpos + base, newpos + y + base)); newpos += y; ep += y
        oldpos += z
    return ins

def load_insns(txts):
    ins = []
    for t in txts:
        for ln in open(t, encoding='utf-8', errors='replace'):
            m = INS_RE.match(ln.rstrip('\n'))
            if m:
                ins.append((int(m.group(1), 16), m.group(3).strip()))
    ins.sort()
    # dedupe by addr
    out = []
    last = None
    for a, t in ins:
        if a != last: out.append((a, t)); last = a
    return out

def split_funcs(ins):
    funcs = []
    cur = None
    for i, (a, t) in enumerate(ins):
        if t.startswith('save '):
            if cur: funcs.append(cur)
            cur = [a, None, i, None]
        if cur is not None and t.startswith('jrc ra'):
            cur[1] = a + 2; cur[3] = i + 1
            funcs.append(cur); cur = None
    if cur: funcs.append(cur)
    return [f for f in funcs if f[1]]

def main():
    args = sys.argv[1:]
    patch, base, txts = args[0], int(args[1], 16), args[2:]
    tsv = None
    if '--tsv' in txts:
        k = txts.index('--tsv'); tsv = txts[k+1]; txts = txts[:k]
    ins = ins_segs_from_patch(patch, base)
    code = load_insns(txts)
    funcs = split_funcs(code)
    # index func start -> func
    rows = []
    for s, e, i0, i1 in funcs:
        blk = [b for b in ins if s <= b[0] < e]
        if blk:
            rows.append((s, e, i1 - i0, len(blk), sum(b[1] - b[0] for b in blk)))
    print(f'funcs={len(funcs)} changed_funcs={len(rows)} ins_blocks_in_funcs={sum(r[3] for r in rows)}/{len(ins)}')
    for s, e, n, k, by in rows:
        print(f'{s:#010x}-{e:#010x} insns={n:5d} blocks={k:3d} bytes={by:4d}')
    if tsv:
        with open(tsv, 'w', encoding='utf-8') as f:
            f.write('start\tend\tinsns\tblocks\tbytes\n')
            for s, e, n, k, by in rows:
                f.write(f'{s:#x}\t{e:#x}\t{n}\t{k}\t{by}\n')

if __name__ == '__main__':
    main()
