# -*- coding: utf-8 -*-
"""D300 A FR: reconstruct function regions from prologue ('st rp,@-r15' runs) and build call graph.
Writes work/d300a_regions.tsv and prints summary.
"""
import re, collections, pickle, bisect

G = 'D:/Documents/Workbuddy/gh/out/'
line_re = re.compile(r'^([0-9a-f]{8})\s+(.*?)\s+len=(\d+)')
ldi_re = re.compile(r'ldi:(?:20|24|32) 0x([0-9a-f]+)')
call_re = re.compile(r'call:?\s+0x([0-9a-f]+)')
callreg = re.compile(r'call:?\s+@r(\d+)')

def parse():
    ins = []
    for ln in open(G + 'd300a_full.txt'):
        m = line_re.match(ln.rstrip())
        if m:
            ins.append((int(m.group(1), 16), m.group(2).strip()))
    return ins

def prologue_start(ins, idx):
    """walk back over save instructions"""
    j = idx
    while j - 1 >= 0:
        t = ins[j-1][1]
        m = re.match(r'(st (mdh|mdl|rp|r\d+)\s*,\s*@-r15)$', t) or re.match(r'(stm[01] \([^)]*\))', t)
        if m:
            j -= 1
            if m.group(1).startswith('stm'):
                # stm0/stm1 can be part of prologue; continue back one more only if further push follows
                continue
            continue
        else:
            break
    return j

def main():
    ins = parse()
    n = len(ins)
    starts = set()
    for i, (a, t) in enumerate(ins):
        if t.startswith('st rp,@-r15'):
            starts.add(prologue_start(ins, i))
    starts = sorted(starts)
    # remove starts that are within another? they are distinct indices
    print('insns', n, 'regions(from push prologue)', len(starts))
    # addresses
    st_addrs = [ins[i][0] for i in starts]
    print('first starts', [hex(x) for x in st_addrs[:6]])
    # assign region id: last start <= i
    rid = [0] * n
    k = -1
    si = 0
    for i in range(n):
        if si < len(starts) and i == starts[si]:
            k = si; si += 1
        rid[i] = k
    # call graph; map target to region if target address == region start addr
    addr2rid = {ins[starts[k]][0]: k for k in range(len(starts))}
    calls = collections.defaultdict(set); callers = collections.defaultdict(set)
    refs = collections.defaultdict(set); rets = collections.Counter()
    size = collections.Counter()
    for i, (a, t) in enumerate(ins):
        k = rid[i]
        if k < 0: continue
        size[k] += 1
        for v in ldi_re.findall(t):
            refs[k].add(int(v, 16))
        mc = call_re.search(t)
        if mc:
            tgt = int(mc.group(1), 16)
            if tgt in addr2rid and addr2rid[tgt] != k:
                j = addr2rid[tgt]
                calls[k].add(j); callers[j].add(k)
        if t.startswith('ret'): rets[k] += 1
    # table
    rows = []
    for k in range(len(starts)):
        s = ins[starts[k]][0]
        e = ins[starts[k+1]-1][0] if k+1 < len(starts) else ins[-1][0]
        rows.append((s, e, size[k], rets[k], len(calls[k]), len(callers[k]), len(refs[k])))
    with open('d300a_regions.tsv', 'w') as f:
        f.write('start\tend\tinsns\trets\tcallees\tcallers\tconsts\n')
        for r in rows:
            f.write('\t'.join([f'{r[0]:#x}', f'{r[1]:#x}'] + [str(x) for x in r[2:]]) + '\n')
    print('regions with >=1 call:', sum(1 for r in rows if r[4]))
    top = sorted(range(len(starts)), key=lambda k: -len(callers[k]))[:25]
    print('\n== top in-degree (called by N regions) ==')
    for k in top:
        print(f'{rows[k][0]:#010x} insns={rows[k][2]:5d} callers={len(callers[k]):3d} callees={len(calls[k]):3d} rets={rows[k][3]}')
    # largest regions
    big = sorted(range(len(starts)), key=lambda k: -rows[k][2])[:15]
    print('\n== largest regions ==')
    for k in big:
        print(f'{rows[k][0]:#010x}-{rows[k][1]:#010x} insns={rows[k][2]:5d} callers={len(callers[k]):2d} callees={len(calls[k]):2d} rets={rows[k][3]}')
    pickle.dump(dict(starts=starts, rows=rows, calls={k: sorted(v) for k, v in calls.items()},
                     callers={k: sorted(v) for k, v in callers.items()},
                     refs={k: sorted(v) for k, v in refs.items()}),
                open('d300a_regions.pkl', 'wb'))

if __name__ == '__main__':
    main()
