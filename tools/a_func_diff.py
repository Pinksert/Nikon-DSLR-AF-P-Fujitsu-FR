# -*- coding: utf-8 -*-
"""align two MIPS16 functions (old txt vs new txt) by normalized mnemonic+operand shape.
usage: python a_func_diff.py <new_txt> <new_start> <new_end> <old_txt> <old_start> <old_end> [maxprint]
"""
import sys, re, difflib

INS_RE = re.compile(r'^([0-9a-f]{8})\s+([0-9a-f]+)\s+(.*)$')
HX = re.compile(r'0x[-0-9a-f]+')

def load(path, s, e):
    out = []
    for ln in open(path, encoding='utf-8', errors='replace'):
        m = INS_RE.match(ln.rstrip('\n'))
        if not m: continue
        a = int(m.group(1), 16)
        if s <= a < e:
            out.append((a, m.group(2), m.group(3).strip()))
    return out

def norm(t):
    t = HX.sub('#', t)
    return t

def main():
    ntxt, ns, ne, otxt, os_, oe = sys.argv[1], int(sys.argv[2],16), int(sys.argv[3],16), sys.argv[4], int(sys.argv[5],16), int(sys.argv[6],16)
    maxp = int(sys.argv[7]) if len(sys.argv) > 7 else 80
    new = load(ntxt, ns, ne); old = load(otxt, os_, oe)
    print(f'new insns={len(new)} old insns={len(old)}  ({ne-ns}B vs {oe-os_}B)')
    # split into 32-bit vs 16-bit aware? simple: treat each line as item
    a = [norm(x[2]) for x in new]; b = [norm(x[2]) for x in old]
    sm = difflib.SequenceMatcher(None, b, a, autojunk=False)
    print(f'ratio={sm.ratio():.3f}')
    def fmt(lst, lo, hi):
        return [f'{lst[i][0]:#x} {lst[i][2]}' for i in range(lo, hi)]
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == 'equal': continue
        print(f'== {tag} old[{i1}:{i2}] new[{j1}:{j2}]')
        for x in fmt(old, i1, i2)[:maxp]: print('  -', x)
        for x in fmt(new, j1, j2)[:maxp]: print('  +', x)

if __name__ == '__main__':
    main()
