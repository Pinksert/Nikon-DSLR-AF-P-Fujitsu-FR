# -*- coding: utf-8 -*-
"""D600 A 1.02->1.03 MIPS16 helper: show inserted/modified blocks for a function
usage: python a_m16_view.py <start_hex> <end_hex> [ctx=4] [mode=ins|all]
"""
import sys, os, pickle, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bsdiff_analyze import analyze

BASE = 0xBFC00000
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OLD = os.path.join(ROOT, 'fw_d600/v102/unpacked/a910010200.bin')
NEW = os.path.join(ROOT, 'fw_d600/v103/unpacked/a910010302.bin')
TXT = 'D:/Documents/Workbuddy/gh/out/m16_4b_5c.txt'
SEGCACHE = os.path.join(ROOT, 'work/d600a_segs.pkl')

INS_RE = re.compile(r'^([0-9a-f]{8})\s+([0-9a-f]+)\s+(.*)$')

def load_txt(path=None):
    path = path or TXT
    ins = []
    for ln in open(path, encoding='utf-8', errors='replace'):
        m = INS_RE.match(ln.rstrip('\n'))
        if not m:
            continue
        ins.append((int(m.group(1), 16), m.group(2), m.group(3).strip()))
    return ins

def get_segs():
    if os.path.exists(SEGCACHE):
        return pickle.load(open(SEGCACHE, 'rb'))
    old = open(OLD, 'rb').read(); new = open(NEW, 'rb').read()
    segs = analyze(old, new, 'D600A 1.02->1.03')
    pickle.dump(segs, open(SEGCACHE, 'wb'))
    return segs

def main():
    s = int(sys.argv[1], 16); e = int(sys.argv[2], 16)
    ctx = int(sys.argv[3]) if len(sys.argv) > 3 else 4
    mode = sys.argv[4] if len(sys.argv) > 4 else 'ins'
    if s < 0x100000:  # file offset given
        s += BASE; e += BASE
    txt = sys.argv[5] if len(sys.argv) > 5 else TXT
    ins = load_txt(txt)
    idx = {a: i for i, (a, h, t) in enumerate(ins)}
    segs = [x for x in get_segs() if x[0] in ('ins', 'mod') and x[1] >= s - BASE and x[2] <= e - BASE]
    if not segs:
        print('no diff segs in range'); return
    shown = set()
    for kind, ns, ne, os_, oe in segs:
        if mode == 'ins' and kind != 'ins':
            continue
        if mode == 'ins' and (ne - ns) < 4:
            continue
        a0 = ns + BASE; a1 = ne + BASE
        print(f'--- {kind} new {a0:#x}-{a1:#x} ({ne-ns}B) old={hex(os_+BASE) if os_ is not None else "-"}')
        i0 = idx.get(a0)
        if i0 is None:
            # find first insn >= a0
            i0 = next((i for i, x in enumerate(ins) if x[0] >= a0), None)
            if i0 is None: continue
            if ins[i0][0] > a1: 
                print('   (no insn inside)'); continue
        # context start
        st = i0
        for _ in range(ctx):
            if st > 0 and ins[st-1][0] < a0 and (a0 - ins[st-1][0]) < 12: st -= 1
        j = i0
        while j < len(ins) and ins[j][0] < a1:
            j += 1
        en = min(len(ins) - 1, j + ctx - 1)
        for k in range(st, en + 1):
            a, h, t = ins[k]
            mark = '*' if a0 <= a < a1 else ' '
            print(f'{mark} {a:#010x} {h:>8s}  {t}')
        print()

if __name__ == '__main__':
    main()
