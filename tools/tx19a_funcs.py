# -*- coding: utf-8 -*-
"""Rebuild a clean TX19A disassembly (via tx19a_dis) for D600 A 1.03 using the
function starts known from the Ghidra MIPS16 dump, and cache it to pickle.

Output pickle: list of (func_start, [ (addr, size, text), ... ])
"""
import sys, os, pickle, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tx19a_dis as TD
from a_func_inv import load_insns, split_funcs

G = 'D:/Documents/Workbuddy/gh/out/'
FILES = ['m16_d600_09_20.txt', 'm16_d600_20_5c.txt', 'm16_d600_5c_80.txt', 'm16_d600_80_b8.txt']
IMG = '../fw_d600/v103/unpacked/a910010302.bin'
BASE = 0xBFC00000


def main():
    img = open(IMG, 'rb').read()
    old = load_insns([G + f for f in FILES])
    funcs = split_funcs(old)
    starts = sorted({f[0] for f in funcs})
    print('function starts from Ghidra split:', len(starts))
    out = []
    for i, s in enumerate(starts):
        end = starts[i + 1] if i + 1 < len(starts) else 0xBFCB8000
        off = s - BASE
        eoff = end - BASE
        ins = []
        while off < eoff and off < len(img):
            sz, txt = TD.decode(img, off)
            ins.append((BASE + off, sz, txt))
            off += sz
        out.append((s, end, ins))
    pickle.dump(out, open('d600a_dis103.pkl', 'wb'))
    n = sum(len(f[2]) for f in out)
    print('funcs', len(out), 'insns', n)
    # quick stats
    import collections
    c = collections.Counter(x[2].split()[0] for f in out for x in f[2])
    print(c.most_common(20))


if __name__ == '__main__':
    main()
