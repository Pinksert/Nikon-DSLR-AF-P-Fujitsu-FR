# -*- coding: utf-8 -*-
"""TX19A (MIPS16e-TX) extension decoder for the instructions Ghidra leaves as <undecoded>.

Ported from the IDA plugin "TX19Av2.cpp" (JollyRogerXP) decoding rules:
  - opcode top 5 bits == 0x1C  -> rrr() group   (addu/subu/sll/srl/sra, mthi/mtlo, di/ei)
  - opcode top 5 bits == 0x1D  -> rr()  group   (slt/sltu, sllv/slrv/srav, cmp/neg/and/or/xor/not,
                                                 mfhi/mflo, seb/seh/zeb/zeh, sfx, mult/div, jalrc...)
  - opcode top 5 bits == 0x1F  -> special group (F800-FFFF): BTST/BCLR/BSET/BINS/BAL/BEXT/LWFP/SWFP
    16-bit form base register is r30 (s8/fp); 32-bit form (preceded by EXTEND 0xF0xx) may take
    base = fp/s8, sp, or a regTable register.

Registers used by the plugin: regTable = [16,17,2,3,4,5,6,7] -> s0,s1,v0,v1,a0,a1,a2,a3
(matching Ghidra's MIPS16 naming where r30 prints as s8).
"""
import struct

R = ['s0', 's1', 'v0', 'v1', 'a0', 'a1', 'a2', 'a3']
GPR = ['zero', 'at', 'v0', 'v1', 'a0', 'a1', 'a2', 'a3', 't0', 't1', 't2', 't3',
       't4', 't5', 't6', 't7', 's0', 's1', 's2', 's3', 's4', 's5', 's6', 's7',
       't8', 't9', 'k0', 'k1', 'gp', 'sp', 's8', 'ra']
BASE = 0xBFC00000


def sgn(v, bit):
    v &= (1 << (bit + 1)) - 1
    return v - (1 << (bit + 1)) if v & (1 << bit) else v


def reg(i):
    return R[i] if 0 <= i < 8 else 'r%d' % i


def rrr(op):
    opc = (op & 3) | (((op >> 7) & 1) << 2)
    if opc in (1, 5):
        rz, ry, rx = (op >> 2) & 7, (op >> 5) & 7, (op >> 8) & 7
        return 'addu %s,%s,%s' % (reg(rz), reg(rx), reg(ry))
    if opc in (3, 7):
        rz, ry, rx = (op >> 2) & 7, (op >> 5) & 7, (op >> 8) & 7
        return 'subu %s,%s,%s' % (reg(rz), reg(rx), reg(ry))
    if opc == 2:
        sa = (op >> 2) & 0x1f
        ry = (op >> 8) & 7
        if sa: return 'sra %s,%d' % (reg(ry), sa)
        return 'mthi %s' % reg((op >> 8) & 7)
    if opc == 4:
        sa = (op >> 2) & 0x1f
        if sa:
            return 'sll %s,%d' % (reg((op >> 8) & 7), sa)
        d = (op >> 8) & 3
        if d == 0: return 'di'
        if d == 1: return 'ei'
        return 'unk_rrr_%04x' % op
    if opc == 6:
        sa = (op >> 2) & 0x1f
        if sa: return 'srl %s,%d' % (reg((op >> 8) & 7), sa)
        return 'mtlo %s' % reg((op >> 8) & 7)
    return 'unk_rrr_%04x' % op


def rr(op, pc):
    f = op & 0x1f
    rx, ry = (op >> 8) & 7, (op >> 5) & 7
    if f == 0:
        sub = (op >> 5) & 7
        if sub == 0: return 'jr %s' % reg((op >> 8) & 7)
        if sub == 1: return 'jr ra'
        if sub == 2: return 'jalr ra,%s' % reg((op >> 8) & 7)
        if sub == 4: return 'jrc %s' % reg((op >> 8) & 7)
        if sub == 5: return 'jrc ra'
        if sub == 6: return 'jalrc ra,%s' % reg((op >> 8) & 7)
        return 'unk_rr0_%04x' % op
    if f == 2: return 'slt %s,%s' % (reg(ry), reg(rx))
    if f == 3: return 'sltu %s,%s' % (reg(ry), reg(rx))
    if f == 4: return 'sllv %s,%s' % (reg(ry), reg(rx))
    if f == 5: return 'break %d' % ((op >> 5) & 0x3f)
    if f == 6: return 'slrv %s,%s' % (reg(ry), reg(rx))
    if f == 7: return 'srav %s,%s' % (reg(ry), reg(rx))
    if f == 8:
        # TX19A MOVFP r32: fp(s8) <- GPR[r32]; 5-bit GPR number in bits 9..5
        return 'movfp ' + GPR[(op >> 5) & 0x1F]
    if f == 0xA: return 'cmp %s,%s' % (reg(rx), reg(ry))
    if f == 0xB: return 'neg %s,%s' % (reg(rx), reg(ry))
    if f == 0xC: return 'and %s,%s' % (reg(rx), reg(ry))
    if f == 0xD: return 'or %s,%s' % (reg(rx), reg(ry))
    if f == 0xE: return 'xor %s,%s' % (reg(rx), reg(ry))
    if f == 0xF: return 'not %s,%s' % (reg(rx), reg(ry))
    if f == 0x10: return 'mfhi %s' % reg(rx)
    if f == 0x11:
        sub = (op >> 5) & 7
        m = {0: 'zeb', 1: 'zeh', 4: 'seb', 5: 'seh'}.get(sub)
        return ('%s %s' % (m, reg(rx))) if m else ('unk_cvt_%04x' % op)
    if f == 0x12: return 'mflo %s' % reg(rx)
    if f == 0x14: return 'sadd %s,%s,%s' % (reg(ry), reg(rx), reg(ry))
    if f == 0x15: return 'ssub %s,%s,%s' % (reg(ry), reg(rx), reg(ry))
    if f == 0x16: return 'madd %s,%s' % (reg(rx), reg(ry))
    if f == 0x17: return 'maddu %s,%s' % (reg(rx), reg(ry))
    if f == 0x18: return 'mult %s,%s' % (reg(rx), reg(ry))
    if f == 0x19: return 'multu %s,%s' % (reg(rx), reg(ry))
    if f == 0x1A: return 'div %s,%s' % (reg(rx), reg(ry))
    if f == 0x1B: return 'divu %s,%s' % (reg(rx), reg(ry))
    if f == 0x1C: return 'mult %s,%s,%s' % (reg(ry), reg(rx), reg(ry))
    if f == 0x1D: return 'multu %s,%s,%s' % (reg(ry), reg(rx), reg(ry))
    if f == 0x1E: return 'dive %s,%s' % (reg(rx), reg(ry))
    if f == 0x1F: return 'diveu %s,%s' % (reg(rx), reg(ry))
    return 'unk_rr_%04x' % op


def special(op, pc, extend=False, op32=None):
    """16-bit SPECIAL (F800-FFFF) or 32-bit SPECIAL when extend=True (op32 = full 32-bit word)."""
    o = op32 if extend else op
    sub = (o >> 8) & 7
    pos3 = (o >> 5) & 7
    base = (o >> 19) & 3
    if extend:
        off = (o & 0x1f) | (((o >> 21) & 0x3f) << 5)
        if sub in (0, 1, 2, 3, 5):
            off |= (((o >> 16) & 3) << 11)
            if base == 0:
                off = sgn(off, 15)
            breg = {0: 's8', 1: 'sp', 2: 'fp', 3: 'r?%d' % base}[base]
        else:
            breg = 's8'
    else:
        off = o & 0x1f
        breg = 's8'
    if sub in (0, 1, 2, 3, 5):
        name = {0: 'btst', 1: 'bclr', 2: 'bset', 3: 'bins', 5: 'bext'}[sub]
        return '%s bit%d,0x%x(%s)' % (name, pos3, off & 0xffffffff, breg), ('R' if sub in (0, 5) else 'W')
    if sub == 4:  # bal
        if extend:
            off = sgn((o & 0x1f) | (((o >> 21) & 0x3f) << 5) | (((o >> 16) & 0x1f) << 11), 15) << 1
            tgt = pc + 4 + off
        else:
            off = sgn(o & 0xff, 7) << 1
            tgt = pc + 2 + off
        return 'bal 0x%08x' % ((tgt) & 0xffffffff), 'J'
    if sub == 6:
        return 'lwfp %s,0x%x(s8)' % (reg((o >> 5) & 7), off & 0xffffffff), 'R'
    if sub == 7:
        return 'swfp %s,0x%x(s8)' % (reg((o >> 5) & 7), off & 0xffffffff), 'W'
    return 'unk_sp_%04x' % o, '-'


def decode_one(op, pc, img=None, off=None):
    """Decode one undecoded 16-bit opcode at pc (op = 16-bit unit). Returns (text, kind, size)."""
    top = (op >> 11) & 0x1f
    if top == 0x1C:
        return rrr(op), 'RRR', 2
    if top == 0x1D:
        return rr(op, pc), 'RR', 2
    if top == 0x1F:
        t, k = special(op, pc, False)
        return t, k, 2
    return 'raw_%04x_%04x' % (op, pc & 0xffff), '?', 2
