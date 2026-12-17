# -*- coding: utf-8 -*-
"""Classify the 33 shared D600/D7100 A-mirror changed functions into 'new form' vs 'old form'
by checking which form D4 1.11 / D4S 1.33 / Df 1.02(03) / D7100 1.03 A mirrors carry.
Old form == D600 A 1.02 twin; new form == D600 A 1.03 changed function.
"""
import sys, os, re, csv, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from a_func_inv import load_insns, split_funcs
from bsdiff_analyze import parse

G = 'D:/Documents/Workbuddy/gh/out/'
BASE = 0xBFC00000
D6NEW = ['m16_d600_09_20.txt', 'm16_d600_20_5c.txt', 'm16_d600_5c_80.txt', 'm16_d600_80_b8.txt']
D6OLD = ['m16_old_09_1f.txt', 'm16_d600old_1f_5b.txt', 'm16_old_5b_80.txt', 'm16_old_80_b8.txt']
CH = ['0xbfc09000', '0xbfc29000', '0xbfc49000', '0xbfc69000', '0xbfc89000', '0xbfca9000']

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

def load_model(files):
    ins = load_insns([G + f for f in files])
    funcs = split_funcs(ins)
    out = []
    for s, e, i0, i1 in funcs:
        seq = [mn(t) for a, t in ins[i0:i1]]
        n = len(seq)
        if n < 3: continue
        out.append(dict(s=s, e=e, n=n, g=grams(seq)))
    return out

def build_old_map(patch):
    ctrls, diff, extra, newsize = parse(open(patch, 'rb').read())
    anchors = []
    oldpos = newpos = 0
    for x, y, z in ctrls:
        if x:
            anchors.append((newpos, oldpos, x))
            oldpos += x; newpos += x
        if y:
            newpos += y
        oldpos += z
    return anchors

def map_off(anchors, new_off):
    lo, hi = 0, len(anchors) - 1
    ans = None
    while lo <= hi:
        mid = (lo + hi) // 2
        ns, os_, ln = anchors[mid]
        if ns <= new_off: ans = (ns, os_, ln); lo = mid + 1
        else: hi = mid - 1
    if ans and ans[0] <= new_off < ans[0] + ans[2]:
        return ans[1] + (new_off - ans[0])
    if ans:
        return ans[1] + ans[2]   # inside insertion after this copy -> end of copy in old
    if anchors:
        ns, os_, ln = anchors[0]
        return max(0, os_ - (ns - new_off))
    return None

def best_match(model, g, n, near=None, win=0x8000):
    best = None; bd = -1.0
    for f in model:
        if near is not None:
            if abs(f['s'] - near) > win: continue
        else:
            if f['n'] < n * 0.6 or f['n'] > n * 1.8: continue
        d = dice(g, f['g'])
        if d > bd: bd = d; best = f
    return best, bd

def main():
    rows = [r for r in csv.DictReader(open('d600a_vs_d7100a_all_changed.tsv', encoding='utf-8'), delimiter='\t')
            if r['d7100_also_changed'] == 'BOTH' and float(r['dice4']) >= 0.55]
    print('shared target funcs:', len(rows))
    newm = load_model(D6NEW); oldm = load_model(D6OLD)
    newby = {f['s']: f for f in newm}
    anchors = build_old_map('d600_A_102_103.bsdiff')
    targets = []
    for r in rows:
        s = int(r['d600_s'], 16)
        fn = newby.get(s)
        if fn is None:
            cand = [f for f in newm if f['s'] <= s < f['e']]
            fn = cand[0] if cand else None
        if fn is None:
            print('NO new func for', r['d600_s']); continue
        # old twin: best mnemonic-dice among old functions in address window [s-0x1600, s+0x200]
        cand = [f for f in oldm if s - 0x1600 <= f['s'] <= s + 0x200]
        of, od = None, -1.0
        for f in cand:
            d = dice(fn['g'], f['g'])
            if d > od: od = d; of = f
        if of is None:
            of, od = best_match(oldm, fn['g'], fn['n'], near=s - 0xC00, win=0x3000)
        targets.append(dict(s=s, fn=fn, of=of, od=od, r=r))
        print(f"  D600new {s:#x} n={fn['n']:4d}  -> old {of['s'] if of else 0:#x} n={of['n'] if of else 0} dice={od:.2f}")

    modelfiles = {
        'D7100_104': ['m16_d7100_20_66.txt','m16_d7100_78.txt','m16_d7100_a2_c4.txt'],
        'D4_111':      ['m16_d4a_' + c + '.txt' for c in CH],
        'D4S_133':     ['m16_d4sa_' + c + '.txt' for c in CH],
        'Df_102':      ['m16_dfa_' + c + '.txt' for c in CH],
        'D7100_103':   ['m16_d7100a103_' + c + '.txt' for c in CH],
    }
    models = {}
    for k, fl in modelfiles.items():
        if all(os.path.exists(G + f) for f in fl):
            models[k] = load_model(fl)
            print(f'loaded {k}: {len(models[k])} funcs')
        else:
            print(f'missing dumps for {k}')

    outrows = []
    for t in targets:
        rec = {'d600_new': hex(t['s']), 'd600_n': t['fn']['n'], 'd7100_104': t['r']['d7100_s'],
               'd600_old': hex(t['of']['s']) if t['of'] else '', 'old_dice': f"{t['od']:.2f}"}
        for k, m in models.items():
            bn, dn = best_match(m, t['fn']['g'], t['fn']['n'])
            bo, do = best_match(m, t['of']['g'], t['of']['n'])
            if dn > do + 0.03: form = 'NEW'
            elif do > dn + 0.03: form = 'OLD'
            else: form = 'TIE'
            rec[k + '_new'] = f'{dn:.2f}'
            rec[k + '_old'] = f'{do:.2f}'
            rec[k] = form
            rec[k + '_bestnew'] = hex(bn['s']) if bn else ''
        outrows.append(rec)
    cols = ['d600_new', 'd600_n', 'd7100_104', 'd600_old', 'old_dice']
    for k in models:
        cols += [k, k + '_new', k + '_old', k + '_bestnew']
    with open('d600a_form_classify.tsv', 'w', encoding='utf-8', newline='') as fo:
        w = csv.DictWriter(fo, fieldnames=cols, delimiter='\t')
        w.writeheader(); w.writerows(outrows)
    print('\n%-11s %-11s %-11s %-9s' % ('d600_new', 'd7100_104', 'd600_old', 'old_dice') + ''.join('%-17s' % k for k in models))
    for r in outrows:
        s = '%-11s %-11s %-11s %-9s' % (r['d600_new'], r['d7100_104'], r['d600_old'], r['old_dice'])
        for k in models:
            s += '%-17s' % (f"{r[k]}({r[k+'_new']}/{r[k+'_old']})")
        print(s)
    # summary: for D4/D4S/Df form counts
    print()
    for k in models:
        c = collections.Counter(r[k] for r in outrows)
        print(k, dict(c))

if __name__ == '__main__':
    main()
