# -*- coding: utf-8 -*-
"""Mini symbolic executor with ROM pointer loading.
Extends a_resolve2: when a word load resolves to a ROM (0xBFC00000-0xBFD00000) address,
the loaded constant is read from the image file and propagated into the destination register,
so accesses through ROM pointer tables (e.g. pointers to RAM status fields) are recovered.
"""
import re, sys, os, collections, struct

G = 'D:/Documents/Workbuddy/gh/out/'
BASE = 0xBFC00000
LINE = re.compile(r'^([0-9a-f]{8})\s+([0-9a-f]+)\s+(.*)$')
ADDIU = re.compile(r'^addiu\s+(\w+),(-?0x[0-9a-f]+)$')
MOVE = re.compile(r'^move\s+(\w+),(\w+)$')
MEM = re.compile(r'(-?0x[0-9a-f]+)\((\w+)\)')
LOAD = {'lb', 'lbu', 'lh', 'lhu', 'lw', 'ld'}
STORE = {'sb', 'sh', 'sw', 'stb', 'sth', 'stw'}

def s16(v):
    v &= 0xffff
    return v - 0x10000 if v >= 0x8000 else v

def load_ins(files):
    ins = []
    for f in files:
        for ln in open(G + f, encoding='utf-8', errors='replace'):
            m = LINE.match(ln.rstrip('\n'))
            if not m: continue
            ins.append((int(m.group(1), 16), len(m.group(2)) == 8, m.group(3).strip()))
    return ins

def get_funcs(ins):
    fs = []; cur = None
    for i, (a, l4, t) in enumerate(ins):
        if t.startswith('save '): cur = i
        if cur is not None and t.startswith('jrc ra'):
            fs.append((cur, i + 1)); cur = None
    return fs

def rom_read(img, addr, op):
    off = addr - BASE
    if off < 0 or off + 4 > len(img): return None
    b = img[off:off+4]
    if op in ('lw', 'ld'):
        return struct.unpack('>I', b)[0]
    if op == 'lbu':
        return b[0]
    if op == 'lb':
        v = b[0]; return v - 256 if v >= 128 else v
    if op == 'lhu':
        return struct.unpack('>H', b[:2])[0]
    if op == 'lh':
        v = struct.unpack('>H', b[:2])[0]; return v - 65536 if v >= 32768 else v
    return None

def run_func(ins, i0, i1, img, acc, ind):
    """acc[addr] = [reads, writes]; ind[addr] = [reads, writes] via indirect (ROM-derived)"""
    reg = {}
    i = i0
    while i < i1:
        a, l4, t = ins[i]
        tt = t.lstrip('_')
        parts = tt.replace(',', ' ').split()
        op = parts[0] if parts else ''
        m = ADDIU.match(tt)
        if m and l4:
            r = m.group(1); u = int(m.group(2), 16) & 0xffff
            if i + 1 < i1:
                t2 = ins[i+1][2].lstrip('_')
                m2 = ADDIU.match(t2)
                if m2 and m2.group(1) == r and ins[i+1][1]:
                    reg[r] = ((u << 16) + s16(int(m2.group(2), 16))) & 0xffffffff
                    i += 2; continue
                mm = MEM.search(t2)
                if mm and mm.group(2) == r and 0 <= int(mm.group(1), 16) < 0x8000:
                    op2 = t2.split()[0]
                    addr = ((u << 16) + int(mm.group(1), 16)) & 0xffffffff
                    tgt = acc if not (addr < BASE and u >= 0x8000) else ind
                    if op2 in STORE: tgt[addr][1] += 1
                    elif op2 in LOAD: tgt[addr][0] += 1
                    if op2 in LOAD and len(t2.replace(',', ' ').split()) > 1:
                        reg[t2.replace(',', ' ').split()[1]] = None
                    i += 2; continue
            reg[r] = None; i += 1; continue
        mm = MEM.search(tt)
        if mm and op in LOAD | STORE:
            base = mm.group(2); off = int(mm.group(1), 16)
            bval = reg.get(base)
            dst = parts[1] if len(parts) > 1 else None
            if bval is not None and 0 <= off < 0x8000:
                addr = (bval + off) & 0xffffffff
                store = (op in STORE)
                # classify: direct (base was immediate-derived) or indirect (base came from loaded pointer)
                tgt = ind if getattr(run_func, '_ind_tag', False) else acc
                if store: tgt[addr][1] += 1
                else: tgt[addr][0] += 1
                if op in LOAD:
                    rv = rom_read(img, addr, op) if BASE <= addr < BASE + len(img) else None
                    if dst: reg[dst] = rv
                    i += 1; continue
            if op in LOAD and dst:
                reg[dst] = None
            i += 1; continue
        mv = MOVE.match(tt)
        if mv:
            reg[mv.group(1)] = reg.get(mv.group(2)); i += 1; continue
        # generic: clear destination
        if parts and len(parts) > 1 and op not in ('sb', 'sh', 'sw', 'stb', 'sth', 'stw', 'beq', 'bne', 'bteqz', 'btnez', 'beqz', 'bnez', 'b', 'bra', 'jal', 'jmp', 'jrc', 'ret', 'cmp', 'cmpi'):
            reg[parts[1]] = None
        i += 1

def main():
    old = '--old' in sys.argv
    files = (['m16_old_09_1f.txt', 'm16_d600old_1f_5b.txt', 'm16_old_5b_80.txt', 'm16_old_80_b8.txt'] if old else
             ['m16_d600_09_20.txt', 'm16_d600_20_5c.txt', 'm16_d600_5c_80.txt', 'm16_d600_80_b8.txt'])
    imgp = ('../fw_d600/v102/unpacked/a910010200.bin' if old else '../fw_d600/v103/unpacked/a910010302.bin')
    img = open(imgp, 'rb').read()
    ins = load_ins(files); fs = get_funcs(ins)
    # note: this simplified version classifies all resolved accesses as acc; run only direct addresses
    res = collections.defaultdict(lambda: {'r': collections.Counter(), 'w': collections.Counter()})
    for i0, i1 in fs:
        acc = collections.defaultdict(lambda: [0, 0])
        reg = {}
        # inline lightweight exec (copy)
        i = i0
        while i < i1:
            a, l4, t = ins[i]; tt = t.lstrip('_'); parts = tt.replace(',', ' ').split()
            op = parts[0] if parts else ''
            m = ADDIU.match(tt)
            if m and l4:
                r = m.group(1); u = int(m.group(2), 16) & 0xffff
                if i + 1 < i1:
                    t2 = ins[i+1][2].lstrip('_'); m2 = ADDIU.match(t2)
                    if m2 and m2.group(1) == r and ins[i+1][1]:
                        reg[r] = ((u << 16) + s16(int(m2.group(2), 16))) & 0xffffffff; i += 2; continue
                    mm = MEM.search(t2)
                    if mm and mm.group(2) == r and 0 <= int(mm.group(1), 16) < 0x8000:
                        op2 = t2.split()[0]; addr = ((u << 16) + int(mm.group(1), 16)) & 0xffffffff
                        if op2 in STORE: acc[addr][1] += 1
                        elif op2 in LOAD:
                            acc[addr][0] += 1
                            if len(t2.replace(',', ' ').split()) > 1:
                                reg[t2.replace(',', ' ').split()[1]] = None
                        i += 2; continue
                reg[r] = None; i += 1; continue
            mm = MEM.search(tt)
            if mm and op in LOAD | STORE:
                base = mm.group(2); off = int(mm.group(1), 16); bval = reg.get(base)
                dst = parts[1] if len(parts) > 1 else None
                if bval is not None and 0 <= off < 0x8000:
                    addr = (bval + off) & 0xffffffff
                    if op in STORE: acc[addr][1] += 1
                    else:
                        acc[addr][0] += 1
                        rv = rom_read(img, addr, op) if BASE <= addr < BASE + len(img) else None
                        if dst: reg[dst] = rv
                        i += 1; continue
                if op in LOAD and dst: reg[dst] = None
                i += 1; continue
            mv = MOVE.match(tt)
            if mv: reg[mv.group(1)] = reg.get(mv.group(2)); i += 1; continue
            if parts and len(parts) > 1 and op not in ('sb','sh','sw','stb','sth','stw','beq','bne','bteqz','btnez','beqz','bnez','b','bra','jal','jmp','jrc','ret','cmp','cmpi'):
                reg[parts[1]] = None
            i += 1
        s = ins[i0][0]
        for addr, (r, w) in acc.items():
            if r: res[addr]['r'][s] += r
            if w: res[addr]['w'][s] += w
    targ = [int(x, 16) for x in sys.argv[1:] if x.startswith('0x')]
    print('mode', 'old' if old else 'new')
    keys = targ if targ else sorted(res)
    for addr in keys:
        v = res.get(addr)
        if not v: print(f'{addr:#010x}: none'); continue
        print(f'{addr:#010x}: reads {sum(v["r"].values())} in {len(v["r"])} funcs; writes {sum(v["w"].values())} in {len(v["w"])} funcs')
        if v['w']: print('    writers:', [(hex(f), n) for f, n in v['w'].most_common(12)])
        if v['r']: print('    readers:', [(hex(f), n) for f, n in v['r'].most_common(12)])

if __name__ == '__main__':
    main()
