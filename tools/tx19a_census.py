# -*- coding: utf-8 -*-
"""TX19A symbolic census over the clean disassembly (tx19a_dis) — round 8.

Tracks register constants (LUI/li/addiu/andi/ori/xori/mov32r/movr32/zeb/..),
reads ROM pointer tables to propagate RAM pointers, tracks stack slots
(lwsp/swsp/sb(sh) sp) and memory accesses.  Crucially it now models the
TX19A SPECIAL memory bit-ops (btst/bext = read; bclr/bset/bins = read-modify-write)
whose base register is s8 (r30/fp).

Usage:
  python tx19a_census.py            # census + report key RAM fields
  python tx19a_census.py 0xffff490f ...   # also dump readers/writers of targets
"""
import sys, os, re, pickle, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tx19a_dis as TD

IMG = '../fw_d600/v103/unpacked/a910010302.bin'
BASE = 0xBFC00000
GPR = TD.GPR
LOW = {'s0', 's1', 'v0', 'v1', 'a0', 'a1', 'a2', 'a3'}
CALLER_SAVED = ['v0', 'v1', 'a0', 'a1', 'a2', 'a3', 't0', 't1', 't2', 't3', 't4', 't5', 't6',
                't7', 't8', 't9', 'k0', 'k1', 'ra']
MEM_RE = re.compile(r'^(-?0x[0-9a-f]+)\((\w+)\)$')
BIT_RE = re.compile(r'^(btst|bext|bclr|bset|bins) bit(\d+),(0x[0-9a-f]+)\((\w+)\)$')
FLOW = ('b', 'beqz', 'bnez', 'bteqz', 'btnez', 'bal', 'jrc', 'jr', 'jalr', 'jalrc', 'eret',
        'sync', 'break', 'di', 'ei', 'nop', 'save', 'restore', 'swrasp')


def toi(x):
    return int(x, 0)


def parse_mem(t):
    m = MEM_RE.match(t)
    if not m:
        return None
    v = toi(m.group(1))
    if v > 0x7fffffff:
        v -= 0x100000000
    return v, m.group(2)


def s32(v):
    v &= 0xffffffff
    return v - 0x100000000 if v >= 0x80000000 else v


def rom_read(img, addr, op):
    off = addr - BASE
    if off < 0 or off + 4 > len(img):
        return None
    b = img[off:off + 4]
    if op in ('lw', 'swsp'):
        import struct
        return struct.unpack('>I', b)[0]
    if op == 'lbu':
        return b[0]
    if op == 'lb':
        v = b[0]; return v - 256 if v >= 128 else v
    import struct
    if op == 'lhu':
        return struct.unpack('>H', b[:2])[0]
    if op == 'lh':
        v = struct.unpack('>H', b[:2])[0]; return v - 65536 if v >= 32768 else v
    return None


def exec_func(img, ins, grow=None):
    """ins: list of (addr,size,text); returns events list of dict."""
    reg = {}
    stack = {}
    ev = []

    def gv(r):
        return reg.get(r)

    def setv(r, v):
        reg[r] = v if (v is None or -0x80000000 <= v <= 0xffffffff) else None

    for pc, sz, t in ins:
        parts = t.replace(',', ' ').split()
        if not parts:
            continue
        op = parts[0]
        rest = parts[1:]
        # --- TX special memory bit ops
        m = BIT_RE.match(t)
        if m:
            nm, bit, off, base = m.group(1), int(m.group(2)), int(m.group(3), 16), m.group(4)
            bv = gv(base)
            if bv is not None:
                addr = (bv + off) & 0xffffffff
                kind = 'R' if nm in ('btst', 'bext') else 'RW'
                ev.append(dict(func=grow, pc=pc, kind=kind, addr=addr, size=1, text=t, bit=bit))
                if nm in ('bclr', 'bset'):
                    # read-modify-write changes the byte value -> cannot track
                    pass
            continue
        # --- prod/load/store
        try:
            if op == 'lui' and len(parts) == 3:
                setv(rest[0], (toi(rest[1]) << 16) & 0xffffffff); continue
            if op == 'li' and len(parts) == 3:
                setv(rest[0], toi(rest[1]) & 0xffffffff); continue
            if op == 'addiu':
                if len(parts) == 3:  # addiu rX, imm  (addiu8: rX += imm)
                    r = rest[0]
                    if gv(r) is not None:
                        setv(r, (gv(r) + toi(rest[1])) & 0xffffffff)
                    continue
                if len(parts) == 4:
                    d, s, imm = rest[0], rest[1], toi(rest[2])
                    setv(d, (gv(s) + imm) & 0xffffffff if gv(s) is not None else None)
                    continue
            if op in ('andi', 'ori', 'xori') and len(parts) == 4:
                d, s, imm = rest[0], rest[1], toi(rest[2]) & 0xffffffff
                if gv(s) is not None:
                    v = gv(s)
                    v = (v & imm) if op == 'andi' else ((v | imm) if op == 'ori' else (v ^ imm))
                    setv(d, v & 0xffffffff)
                else:
                    setv(d, None)
                continue
            if op == 'mov32r' and len(parts) == 3:  # dst gpr <- src low
                setv(rest[0], gv(rest[1])); continue
            if op == 'movr32' and len(parts) == 3:  # dst low <- src GPR
                setv(rest[0], gv(rest[1])); continue
            if op == 'movfp' and len(parts) == 2:  # fp(s8) <- src GPR
                setv('s8', gv(rest[0])); continue
            if op in ('zeb', 'zeh'):
                r = rest[0]
                if gv(r) is not None:
                    setv(r, gv(r) & (0xff if op == 'zeb' else 0xffff))
                continue
            if op in ('seb', 'seh'):
                r = rest[0]
                if gv(r) is not None:
                    v = gv(r) & (0xff if op == 'seb' else 0xffff)
                    bits = 8 if op == 'seb' else 16
                    if v & (1 << (bits - 1)):
                        v -= (1 << bits)
                    setv(r, v & 0xffffffff)
                continue
            if op in ('srl', 'sll', 'sra') and len(parts) == 3:
                d, s, sh = rest[0], rest[1], int(rest[2])
                if gv(s) is not None:
                    v = gv(s) & 0xffffffff
                    if op == 'srl': v = v >> sh
                    elif op == 'sll': v = (v << sh) & 0xffffffff
                    else:
                        sv = s32(v) >> sh
                        v = sv & 0xffffffff
                    setv(d, v)
                else:
                    setv(d, None)
                continue
            if op == 'addu' and len(parts) == 4:
                d, s1, s2 = rest
                if gv(s1) is not None and gv(s2) is not None:
                    setv(d, (gv(s1) + gv(s2)) & 0xffffffff)
                else:
                    setv(d, None)
                continue
            if op == 'subu' and len(parts) == 4:
                d, s1, s2 = rest
                if gv(s1) is not None and gv(s2) is not None:
                    setv(d, (gv(s1) - gv(s2)) & 0xffffffff)
                else:
                    setv(d, None)
                continue
            if op == 'move' and len(parts) == 3:
                setv(rest[0], gv(rest[1])); continue
        except Exception:
            pass
        # --- memory loads/stores
        if op in ('lw', 'lb', 'lbu', 'lh', 'lhu', 'lwsp', 'sw', 'sb', 'sh', 'swsp', 'lwfp', 'swfp'):
            if op in ('lwsp', 'swsp'):
                m = MEM_RE.match(rest[-1]) if rest else None
                if m and m.group(2) == 'sp':
                    off = toi(m.group(1))
                    if off > 0x7fffffff: off -= 0x100000000
                    if op == 'lwsp':
                        if len(rest) >= 2:
                            setv(rest[0], stack.get(off))
                    else:
                        stack[off] = gv(rest[0]) if rest else None
                continue
            if op == 'lwfp':
                if len(rest) >= 2:
                    setv(rest[0], None)
                continue
            if op == 'swfp':
                continue
            if len(rest) < 2:
                continue
            mm = parse_mem(rest[-1])
            if mm is None:
                if op in ('lw', 'lb', 'lbu', 'lh', 'lhu'):
                    setv(rest[0], None)
                continue
            off, base = mm
            bv = gv(base)
            regname = rest[0] if op not in ('sw', 'sb', 'sh') else rest[0]
            if op in ('sw', 'sb', 'sh'):
                size = {'sb': 1, 'sh': 2, 'sw': 4}[op]
                if base == 'sp' and bv is None:
                    # sp-relative stack store
                    stack[off & 0xffffffff] = gv(rest[0]) if off >= 0 else None
                    continue
                if bv is not None:
                    addr = (bv + off) & 0xffffffff
                    ev.append(dict(func=grow, pc=pc, kind='W', addr=addr, size=size, text=t, bit=None))
                continue
            # loads
            size = {'lb': 1, 'lbu': 1, 'lh': 2, 'lhu': 2, 'lw': 4}[op]
            if base == 'sp' and bv is None:
                if op == 'lw':
                    setv(rest[0], stack.get(off & 0xffffffff))
                else:
                    setv(rest[0], None)
                continue
            if bv is not None:
                addr = (bv + off) & 0xffffffff
                if BASE <= addr < BASE + len(img):
                    setv(rest[0], rom_read(img, addr, op))
                else:
                    ev.append(dict(func=grow, pc=pc, kind='R', addr=addr, size=size, text=t, bit=None))
                    setv(rest[0], None)
            else:
                setv(rest[0], None)
            continue
        # --- calls: clobber caller-saved
        if op == 'jal':
            for r in CALLER_SAVED:
                reg[r] = None
            continue
        if op in ('jalr', 'jalrc'):
            for r in CALLER_SAVED:
                reg[r] = None
            continue
        # generic: clear destination of ops we don't model
        if op not in FLOW and len(rest) >= 1 and op not in ('cmp', 'cmpi', 'slt', 'sltiv', 'slti', 'sltiu', 'sltu', 'sllv', 'slrv', 'srav', 'mult', 'multu', 'div', 'divu'):
            setv(rest[0], None)
    return ev


def main():
    img = open(IMG, 'rb').read()
    F = pickle.load(open('d600a_dis103.pkl', 'rb'))
    allev = []
    for s, e, ins in F:
        allev.extend(exec_func(img, ins, grow=s))
    pickle.dump(allev, open('d600a_events103.pkl', 'wb'))
    Rc = collections.Counter(); Wc = collections.Counter()
    Rf = collections.defaultdict(set); Wf = collections.defaultdict(set)
    for e in allev:
        a = e['addr']
        if not (0xFFFF0000 <= a <= 0xFFFFE000):
            continue
        for k in range(e['size']):
            if e['kind'] == 'R':
                Rc[a + k] += 1; Rf[a + k].add(e['func'])
            elif e['kind'] == 'W':
                Wc[a + k] += 1; Wf[a + k].add(e['func'])
            else:
                Rc[a + k] += 1; Wc[a + k] += 1
                Rf[a + k].add(e['func']); Wf[a + k].add(e['func'])
    pickle.dump((dict(Rc), dict(Wc), {k: list(v) for k, v in Rf.items()}, {k: list(v) for k, v in Wf.items()}),
                open('d600a_census8.pkl', 'wb'))
    print('events', len(allev), 'ram bytes read', len(Rc), 'written', len(Wc))

    targets = [int(x, 16) for x in sys.argv[1:]] or [0xFFFF490F, 0xFFFF493E, 0xFFFF4944, 0xFFFF4FAD, 0xFFFF493D]
    for T in targets:
        print('=' * 64)
        print(f'target {T:#010x}: read {Rc[T]} ({len(Rf[T])} funcs)  write {Wc[T]} ({len(Wf[T])} funcs)')
        wr = [e for e in allev if e['addr'] <= T < e['addr'] + e['size'] and e['kind'] in ('W', 'RW')]
        rd = [e for e in allev if e['addr'] == T and e['kind'] in ('R', 'RW')]
        print('  writers:')
        for e in wr:
            print(f"    {e['pc']:#x} f={e['func']:#x} {e['kind']} {e['text']}")
        print('  readers (first 12):')
        for e in rd[:12]:
            print(f"    {e['pc']:#x} f={e['func']:#x} {e['kind']} {e['text']}")


if __name__ == '__main__':
    main()
