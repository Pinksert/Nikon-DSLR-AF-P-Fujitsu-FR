# -*- coding: utf-8 -*-
"""D300 A (FR, base 0x80000) call graph + peripheral/global address clustering.
Inputs: gh/out/d300a_funcs.txt, gh/out/d300a_full.txt
"""
import re, sys, collections, os

G = 'D:/Documents/Workbuddy/gh/out/'
FUNCS = G + 'd300a_funcs.txt'
DISAS = G + 'd300a_full.txt'
BASE = 0x80000

line_re = re.compile(r'^([0-9a-f]{8})\s+(.*?)\s+len=(\d+)')
ldi_re = re.compile(r'ldi:(?:20|24|32) 0x([0-9a-f]+)')
call_re = re.compile(r'call:?\s+0x([0-9a-f]+)')
jmp_re = re.compile(r'\bjmp\s+0x([0-9a-f]+)')

def load_funcs():
    out = []
    for ln in open(FUNCS):
        p = ln.strip().split(',')
        if len(p) < 3: continue
        out.append((int(p[0], 16), int(p[1]), p[2]))
    out.sort()
    return out

def main():
    funcs = load_funcs()
    starts = [f[0] for f in funcs]
    import bisect
    def find_func(a):
        i = bisect.bisect_right(starts, a) - 1
        if i >= 0 and funcs[i][0] <= a < funcs[i][0] + funcs[i][1]:
            return i
        return None
    calls = collections.defaultdict(set)   # caller -> callees
    callers = collections.defaultdict(set)
    refs = collections.defaultdict(set)    # func -> set of immediate consts (low addresses only separate)
    insn_count = collections.Counter()
    for ln in open(DISAS):
        m = line_re.match(ln.rstrip())
        if not m: continue
        a = int(m.group(1), 16); t = m.group(2)
        fi = find_func(a)
        if fi is None: continue
        insn_count[fi] += 1
        for v in ldi_re.findall(t):
            refs[fi].add(int(v, 16))
        mc = call_re.search(t)
        if mc:
            tgt = int(mc.group(1), 16)
            j = None
            if len(starts):
                k = bisect.bisect_right(starts, tgt) - 1
                if k >= 0 and funcs[k][0] == tgt: j = k
            if j is not None:
                calls[fi].add(j); callers[j].add(fi)
    print('functions', len(funcs), 'with instructions', len(insn_count))
    # top callers count
    top = sorted(((len(v), k) for k, v in callers.items()), reverse=True)[:20]
    print('\n== top called functions (in-degree) ==')
    for n, k in top:
        print(f'{funcs[k][0]:#010x} size={funcs[k][1]:5d} insns={insn_count[k]:5d} callers={n}')
    # memory pages
    print('\n== page reference hist by function count ==')
    pfuncs = collections.defaultdict(set)
    for fi, vs in refs.items():
        for v in vs:
            if v < 0x80000 or v >= 0x100000:
                pfuncs[v >> 12].add(fi)
    for p, fs in sorted(pfuncs.items(), key=lambda kv: -len(kv[1]))[:25]:
        print(f'page {p<<12:#07x}: funcs={len(fs):4d}')
    print('\n== functions with most 0x3fxxx refs ==')
    fs = sorted(((sum(1 for v in refs[fi] if 0x3f000 <= v < 0x40000), fi) for fi in refs), reverse=True)[:25]
    for n, fi in fs:
        print(f'{funcs[fi][0]:#010x} size={funcs[fi][1]:5d} insns={insn_count[fi]:4d} calls={len(calls[fi])} callers={len(callers[fi])} 3frefs={n}')
    # save graph pickle
    import pickle
    pickle.dump(dict(funcs=funcs, calls={k: sorted(v) for k, v in calls.items()},
                     callers={k: sorted(v) for k, v in callers.items()},
                     refs={k: sorted(v) for k, v in refs.items()},
                     insn_count=dict(insn_count)), open(os.path.dirname(os.path.abspath(__file__)) + '/d300a_graph.pkl', 'wb'))

if __name__ == '__main__':
    main()
