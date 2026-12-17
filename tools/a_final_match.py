# -*- coding: utf-8 -*-
"""Consolidated D600 A 1.03 vs D7100 A 1.04 changed-function comparison.
- real change := insert blocks overlapping decoded code >= 8 bytes
- matches every D600 real-changed function against all D7100 functions by mnemonic 4-gram dice
- assigns call-graph components among changed functions
outputs work/d600a_vs_d7100a_all_changed.tsv and prints summary.
"""
import sys, os, re, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from a_func_inv import ins_segs_from_patch, load_insns, split_funcs

G = 'D:/Documents/Workbuddy/gh/out/'
D6F = ['m16_d600_09_20.txt', 'm16_d600_20_5c.txt', 'm16_d600_5c_80.txt', 'm16_d600_80_b8.txt']
D7F = ['m16_d7100_20_66.txt', 'm16_d7100_78.txt', 'm16_d7100_a2_c4.txt']
BASE = 0xBFC00000

def mn(t):
    t = t.strip()
    if t.startswith('_'): t = t[1:]
    if t.startswith('<undecoded>'): return 'UNK'
    return t.split()[0] if t else '?'

def grams(seq, n=4):
    s = ['<s>'] * (n - 1) + seq
    return set(tuple(s[i:i+n]) for i in range(len(s) - n + 1))

def dice(a, b):
    if not a or not b: return 0.0
    return 2.0 * len(a & b) / (len(a) + len(b))

def build(files, patch):
    ins = load_insns([G + f for f in files])
    segs = [s for s in ins_segs_from_patch(patch, BASE) if s[0] < BASE + 0x100000]
    funcs = split_funcs(ins)
    spans = {}
    for i, a in enumerate(x[0] for x in ins):
        nxt = ins[i+1][0] if i+1 < len(ins) else a + 2
        spans[a] = (a, nxt)
    def covered(bs, be):
        tot = 0
        for a, (s, e) in spans.items():
            lo = max(s, bs); hi = min(e, be)
            if hi > lo: tot += hi - lo
        return tot
    out = []
    for s, e, i0, i1 in funcs:
        blk = [b for b in segs if s <= b[0] < e]
        cb = sum(covered(b[0], b[1]) for b in blk)
        tb = sum(b[1]-b[0] for b in blk)
        seq = [mn(t) for a, t in ins[i0:i1]]
        calls = []
        for a, t in ins[i0:i1]:
            m = re.match(r'(?:jal|_jal)\s+0x([0-9a-f]+)', t.strip())
            if m: calls.append(int(m.group(1), 16))
        out.append(dict(s=s, e=e, n=i1-i0, blk=len(blk), tb=tb, cb=cb, g=grams(seq), calls=calls, changed=bool(blk)))
    return out, ins

def components(chg):
    par = {f['s']: f['s'] for f in chg}
    def find(x):
        while par[x] != x:
            par[x] = par[par[x]]; x = par[x]
        return x
    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb: par[rb] = ra
    sset = set(par)
    for f in chg:
        for t in f['calls']:
            if t in sset: union(f['s'], t)
    roots = collections.defaultdict(list)
    for f in chg: roots[find(f['s'])].append(f['s'])
    return {s: sorted(v) for s, v in roots.items()}, {s: find(s) for s in sset}

def main():
    f6, _ = build(D6F, 'd600_A_102_103.bsdiff')
    f7, _ = build(D7F, 'd7100_A_103_104.bsdiff')
    r6 = [f for f in f6 if f['cb'] >= 8]
    r7 = [f for f in f7 if f['cb'] >= 8]
    all7 = [f for f in f7 if f['n'] >= 3]
    r7s = {(f['s'], f['e']) for f in r7}
    comp, rootof = components(r6)
    # label components by min start
    lab = {}
    for i, (rt, members) in enumerate(sorted(comp.items(), key=lambda kv: min(kv[1]))):
        for m in members: lab[m] = f'C{i+1}({len(members)})'
    rows = []
    used = set()
    for f in r6:
        best = max(all7, key=lambda g: dice(f['g'], g['g']))
        d = dice(f['g'], best['g'])
        inr7 = best['s'] in {x['s'] for x in r7}
        rows.append(dict(f6=f, f7=best, dice=d, both=inr7))
        if inr7 and d >= 0.55: used.add(best['s'])
    rows.sort(key=lambda r: r['f6']['s'])
    with open('d600a_vs_d7100a_all_changed.tsv', 'w', encoding='utf-8') as fo:
        fo.write('d600_s\td600_e\td600_n\td600_blk\td600_codeB\td600_graph\td7100_s\td7100_e\td7100_n\td7100_blk\td7100_codeB\tdice4\td7100_also_changed\n')
        for r in rows:
            a, b = r['f6'], r['f7']
            fo.write(f"{a['s']:#x}\t{a['e']:#x}\t{a['n']}\t{a['blk']}\t{a['cb']}\t{lab[a['s']]}\t{b['s']:#x}\t{b['e']:#x}\t{b['n']}\t{b['blk']}\t{b['cb']}\t{r['dice']:.2f}\t{'BOTH' if r['both'] else 'only600'}\n")
    print(f'D600 real-changed={len(r6)}  D7100 real-changed={len(r7)}')
    nb = sum(1 for r in rows if r['both'] and r['dice'] >= 0.55)
    print(f'D600 changed with matching D7100 changed twin (dice>=0.55): {nb}')
    print('components among D600 changed functions (by call graph):')
    for rt, mem in sorted(comp.items(), key=lambda kv: min(kv[1])):
        print(f"  {lab[mem[0]]}: " + ', '.join(hex(x) for x in mem))
    print('\nD7100 real-changed unmatched:', [hex(f['s']) for f in r7 if f['s'] not in used])

if __name__ == '__main__':
    main()
