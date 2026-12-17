# -*- coding: utf-8 -*-
"""TX19A MIPS16 store-span analyzer (round 7).

Extends a_resolve3 by recording *byte spans* of stores (sb=1, sh=2, sw=4) so that
a target byte written as part of a wider store (e.g. 0xFFFF490F is the low byte of
`sw ..., 0x490c(base)` / 0xFFFF4944 inside `sw ..., 0x4940(base)`) is detected.

Outputs for each requested byte address:
  - covering stores (func, pc, insn, span)
  - covering loads
  - non-covering literal-offset accesses to help spot base-unknown writers
"""
import re, sys, collections, struct

G = 'D:/Documents/Workbuddy/gh/out/'
BASE = 0xBFC00000
LINE = re.compile(r'^([0-9a-f]{8})\s+([0-9a-f]+)\s+(.*)$')
ADDIU = re.compile(r'^addiu\s+(\w+),(-?0x[0-9a-f]+)$')
MOVE = re.compile(r'^move\s+(\w+),(\w+)$')
MEM = re.compile(r'(-?0x[0-9a-f]+)\((\w+)\)')
OPMEM = re.compile(r'^(sb|sh|sw|lb|lbu|lh|lhu|lw)\s+(\w+),(-?0x[0-9a-f]+)\((\w+)\)$')
LOAD = {'lb', 'lbu', 'lh', 'lhu', 'lw', 'ld'}
STORE = {'sb', 'sh', 'sw', 'stb', 'sth', 'stw'}
SIZE = {'sb': 1, 'stb': 1, 'sh': 2, 'sth': 2, 'sw': 4, 'stw': 4,
        'lb': 1, 'lbu': 1, 'lh': 2, 'lhu': 2, 'lw': 4, 'ld': 4}
NO_DST = {'beq', 'bne', 'bteqz', 'btnez', 'beqz', 'bnez', 'b', 'bra', 'jal', 'jrc', 'ret',
          'cmp', 'cmpi', 'slt', 'slti', 'sltiu', 'btst', 'btsth', 'btstl', 'jmp'}


def s16(v):
    v &= 0xffff
    return v - 0x10000 if v >= 0x8000 else v


def load(files):
    ins = []
    for f in files:
        for ln in open(G + f, encoding='utf-8', errors='replace'):
            m = LINE.match(ln.rstrip('\n'))
            if not m:
                continue
            a = int(m.group(1), 16)
            hx = m.group(2)
            t = m.group(3).strip()
            ins.append((a, len(hx) == 8, t))
    ins.sort()
    return ins


def get_funcs(ins):
    fs = []; cur = None
    for i, (a, l4, t) in enumerate(ins):
        if t.startswith('save '):
            cur = i
        if cur is not None and t.startswith('jrc ra'):
            fs.append((cur, i + 1)); cur = None
    return fs


def rom_read(img, addr, op):
    off = addr - BASE
    if off < 0 or off + 4 > len(img):
        return None
    b = img[off:off + 4]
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


def run_func(ins, i0, i1, img, events):
    """events: list of dict(pc, op, addr, size, base_known, dst)"""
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
                t2 = ins[i + 1][2].lstrip('_')
                m2 = ADDIU.match(t2)
                if m2 and m2.group(1) == r and ins[i + 1][1]:
                    reg[r] = ((u << 16) + s16(int(m2.group(2), 16))) & 0xffffffff
                    i += 2; continue
                mm = MEM.search(t2)
                if mm and mm.group(2) == r and 0 <= int(mm.group(1), 16) < 0x8000:
                    addr = ((u << 16) + int(mm.group(1), 16)) & 0xffffffff
                    op2 = t2.split()[0]
                    if op2 in STORE:
                        events.append(dict(pc=a, op=op2, addr=addr, size=SIZE.get(op2, 1),
                                           known=True, dst=None))
                    elif op2 in LOAD:
                        events.append(dict(pc=a, op=op2, addr=addr, size=SIZE.get(op2, 1),
                                           known=True, dst=t2.replace(',', ' ').split()[1]))
                    i += 2; continue
            reg[r] = None; i += 1; continue
        mm = MEM.search(tt)
        if mm and op in LOAD | STORE:
            base = mm.group(2); off = int(mm.group(1), 16)
            bval = reg.get(base)
            dst = parts[1] if len(parts) > 1 else None
            if bval is not None and 0 <= off < 0x8000:
                addr = (bval + off) & 0xffffffff
                events.append(dict(pc=a, op=op, addr=addr, size=SIZE.get(op, 1),
                                   known=True, dst=dst if op in LOAD else None))
                if op in LOAD:
                    rv = rom_read(img, addr, op) if BASE <= addr < BASE + len(img) else None
                    if dst:
                        reg[dst] = rv
                    i += 1; continue
            else:
                events.append(dict(pc=a, op=op, addr=None, size=SIZE.get(op, 1),
                                   known=False, dst=dst if op in LOAD else None, off=off))
            if op in LOAD and dst:
                reg[dst] = None
            i += 1; continue
        mv = MOVE.match(tt)
        if mv:
            reg[mv.group(1)] = reg.get(mv.group(2)); i += 1; continue
        if parts and len(parts) > 1 and op not in NO_DST:
            reg[parts[1]] = None
        i += 1


def main():
    old = '--old' in sys.argv
    files = (['m16_old_09_1f.txt', 'm16_d600old_1f_5b.txt', 'm16_old_5b_80.txt', 'm16_old_80_b8.txt'] if old else
             ['m16_d600_09_20.txt', 'm16_d600_20_5c.txt', 'm16_d600_5c_80.txt', 'm16_d600_80_b8.txt'])
    imgp = ('../fw_d600/v102/unpacked/a910010200.bin' if old else
            '../fw_d600/v103/unpacked/a910010302.bin')
    img = open(imgp, 'rb').read()
    ins = load(files); fs = get_funcs(ins)
    targets = [int(x, 16) for x in sys.argv[1:] if x.startswith('0x')]

    events = []
    fstart = []
    for i0, i1 in fs:
        ev = []
        run_func(ins, i0, i1, img, ev)
        s = ins[i0][0]
        for e in ev:
            e['func'] = s
        events.extend(ev)

    for T in targets:
        print('=' * 60)
        print(f'target {T:#010x}')
        wr = [e for e in events if e['addr'] is not None and e['addr'] <= T < e['addr'] + e['size']
              and e['op'] in STORE]
        rd = [e for e in events if e['addr'] is not None and e['addr'] <= T < e['addr'] + e['size']
              and e['op'] in LOAD and e['size'] == 1]
        print(f'  covering writers: {len(wr)}')
        for e in sorted(wr, key=lambda x: x['pc']):
            print(f"    {e['pc']:#x} func {e['func']:#x}  {e['op']} -> {e['addr']:#x}+{e['size']}  (byte+{T-e['addr']})")
        print(f'  byte readers: {len(rd)} in {len({e["func"] for e in rd})} funcs')
        # unknown-base stores whose small literal offset could alias these low bits (base==0xFFFF0000 unknown)
        low = T & 0x7fff
        unk = [e for e in events if (not e['known']) and e['op'] in STORE
               and abs(e.get('off', 0) - low) < 4]
        print(f'  unknown-base stores w/ near literal offset: {len(unk)}')
        for e in unk[:8]:
            print(f"    {e['pc']:#x} func {e['func']:#x} {e['op']} off={e['off']:#x}")


if __name__ == '__main__':
    main()
