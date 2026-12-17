# -*- coding: utf-8 -*-
"""Clean-decode diff (1.02 vs 1.03) for the 33 shared changed D600 A functions."""
import sys, os, re, csv, pickle, difflib, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

BR = ('b', 'beqz', 'bnez', 'btnez', 'bteqz', 'bal', 'jal', 'jalx', 'jalr', 'jalrc')
NUM = re.compile(r'0x[0-9a-f]+|-?\d+')


def norm(t):
    p = t.split(None, 1)
    op = p[0]
    if op in BR:
        return op + ' @'
    if len(p) > 1:
        return op + ' ' + re.sub(r'0x[0-9a-f]+', '0xN', p[1])
    return op


def grams(seq):
    return collections.Counter(tuple(seq[i:i + 4]) for i in range(max(0, len(seq) - 3)))


def dice(a, b):
    if not a or not b:
        return 0.0
    inter = sum((a & b).values())
    return 2.0 * inter / (sum(a.values()) + sum(b.values()))


def main():
    new = pickle.load(open('d600a_dis103.pkl', 'rb'))
    old = pickle.load(open('d600a_dis102.pkl', 'rb'))
    newd = {s: (e, ins) for s, e, ins in new}
    oldl = [(s, [norm(x[2]) for x in ins]) for s, e, ins in old]
    oldg = [(s, grams(seq), len(seq)) for s, seq in oldl]
    rows = [r for r in csv.DictReader(open('d600a_vs_d7100a_all_changed.tsv'), delimiter='\t')
            if r['d7100_also_changed'] == 'BOTH' and float(r['dice4']) >= 0.55]
    out = open('a_clean_diffs.txt', 'w', encoding='utf-8')
    summary = []
    for r in rows:
        s = int(r['d600_s'], 16)
        e, ins = newd[s]
        nseq = [norm(x[2]) for x in ins]
        ng = grams(nseq)
        cands = [(dice(ng, g), os_) for os_, g, n in oldg if s - 0x1800 <= os_ <= s + 0x200]
        cands.sort(reverse=True)
        if not cands:
            continue
        od, os_ = cands[0]
        oins = [ins2 for s2, e2, ins2 in old if s2 == os_][0]
        oseq = [norm(x[2]) for x in oins]
        sm = difflib.SequenceMatcher(None, oseq, nseq, autojunk=False)
        blocks = [b for b in sm.get_opcodes() if b[0] != 'equal']
        summary.append((s, os_, len(oins), len(ins), od, sm.ratio(), len(blocks)))
        out.write('=' * 90 + '\n')
        out.write(f'NEW {s:#x}-{e:#x} n={len(ins)}   OLD {os_:#x} n={len(oins)}   4gram-dice={od:.2f} seq-ratio={sm.ratio():.2f} blocks={len(blocks)}\n')
        for tag, i1, i2, j1, j2 in blocks:
            out.write(f'--- {tag} old[{i1}:{i2}] new[{j1}:{j2}]\n')
            for k in range(i1, i2):
                out.write(f'  - {oins[k][0]:08x} {oins[k][2]}\n')
            for k in range(j1, j2):
                out.write(f'  + {ins[k][0]:08x} {ins[k][2]}\n')
        out.write('\n')
    out.close()
    print('funcs', len(summary))
    for row in summary:
        print(f'{row[0]:#x} <-old {row[1]:#x} o{row[2]:3d}/n{row[3]:3d} d4={row[4]:.2f} ratio={row[5]:.2f} blk={row[6]}')


if __name__ == '__main__':
    main()
