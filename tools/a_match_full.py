# -*- coding: utf-8 -*-
"""match all changed functions of D600 A vs all functions of D7100 A by mnemonic 4-gram dice.
usage: python a_match_full.py
"""
import sys, os, re, pickle
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from a_func_inv import ins_segs_from_patch, load_insns, split_funcs

G = 'D:/Documents/Workbuddy/gh/out/'
D6F = ['m16_d600_09_20.txt', 'm16_d600_20_5c.txt', 'm16_d600_5c_80.txt', 'm16_d600_80_b8.txt']
D7F = ['m16_d7100_20_66.txt', 'm16_d7100_78.txt', 'm16_d7100_a2_c4.txt']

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

def build(txts, base, patch):
    ins = load_insns([G + t for t in txts])
    funcs = split_funcs(ins)
    # get insn text per func via index
    ins_by_addr = dict(ins)
    out = []
    for s, e, i0, i1 in funcs:
        texts = [text for (a, text) in ins if s <= a < e]
        seq = [mn(t) for t in texts]
        out.append(dict(s=s, e=e, n=len(texts), g=grams(seq)))
    return out, ins_segs_from_patch(patch, base)

def main():
    f6, i6 = build(D6F, 0xBFC00000, 'd600_A_102_103.bsdiff')
    f7, i7 = build(D7F, 0xBFC00000, 'd7100_A_103_104.bsdiff')
    c6 = [f for f in f6 if any(f['s'] <= b[0] < f['e'] for b in i6)]
    c7 = [f for f in f7 if any(f['s'] <= b[0] < f['e'] for b in i7)]
    c7s = {(f['s'], f['e']) for f in c7}
    c6s = {(f['s'], f['e']) for f in c6}
    print('D600 changed', len(c6), ' D7100 changed', len(c7))
    rows = []
    used7 = set()
    for f in c6:
        best = max(f7, key=lambda g: dice(f['g'], g['g']))
        d = dice(f['g'], best['g'])
        both = best['s'] in {x['s'] for x in c7}
        # second best
        rows.append((f['s'], f['e'], f['n'], best['s'], best['e'], best['n'], d, both))
    rows.sort(key=lambda r: r[0])
    print('%-9s %-9s %4s | %-9s %-9s %4s %5s %5s' % ('d600_s', 'd600_e', 'n', 'd7100_s', 'd7100_e', 'n', 'dice', 'both'))
    for r in rows:
        print('%08x %08x %4d | %08x %08x %4d %5.2f %5s' % (r[0], r[1], r[2], r[3], r[4], r[5], r[6], 'BOTH' if r[7] else '-'))
    # D7100 changed not matched by any D600 changed with dice>=0.55
    matched7 = {r[3] for r in rows if r[6] >= 0.55}
    print('\nD7100 changed functions not matched (dice<0.55):')
    for f in c7:
        if f['s'] not in matched7:
            print('  %08x-%08x n=%d' % (f['s'], f['e'], f['n']))
    # also count counts
    print('\nmatched >=0.9:', sum(1 for r in rows if r[6] >= 0.9), ' >=0.7:', sum(1 for r in rows if r[6] >= 0.7), ' >=0.55:', sum(1 for r in rows if r[6] >= 0.55))
    pickle.dump(rows, open('d600a_d7100a_fullmatch.pkl', 'wb'))

if __name__ == '__main__':
    main()
