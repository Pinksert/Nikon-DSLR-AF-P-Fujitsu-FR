# -*- coding: utf-8 -*-
"""Full TX19A (MIPS16e-TX) instruction decoder, ported from the IDA plugin TX19Av2.cpp.

Covers the 16-bit ISA (all 0x0000-0xFFFF first halfwords) including the TX extensions:
  - 0xF000-0xF7FF = EXTEND prefix -> 32-bit instruction (second halfword + prefix bits)
  - 0x1C top5 = RRR group; 0x1D top5 = RR group; 0x1F top5 = SPECIAL (F800-FFFF)
  - SPECIAL (16-bit) base register is r30 (s8/fp): btst/bclr/bset/bins/bal/bext/lwfp/swfp

API:
  decode(buf, off, base=0xBFC00000) -> (size, text)
"""
R = ['s0', 's1', 'v0', 'v1', 'a0', 'a1', 'a2', 'a3']
MOVE_T = [0, 8, 16, 24, 1, 9, 17, 25, 2, 10, 18, 26, 3, 11, 19, 27,
          4, 12, 20, 28, 5, 13, 21, 29, 6, 14, 22, 30, 7, 15, 23, 31]
GPR = {0: 'zero', 1: 'at', 2: 'v0', 3: 'v1', 4: 'a0', 5: 'a1', 6: 'a2', 7: 'a3',
       8: 't0', 9: 't1', 10: 't2', 11: 't3', 12: 't4', 13: 't5', 14: 't6', 15: 't7',
       16: 's0', 17: 's1', 18: 's2', 19: 's3', 20: 's4', 21: 's5', 22: 's6', 23: 's7',
       24: 't8', 25: 't9', 26: 'k0', 27: 'k1', 28: 'gp', 29: 'sp', 30: 's8', 31: 'ra'}
SREG = {0: 's0', 1: 's1', 2: 'v0', 3: 'v1', 4: 'a0', 5: 'a1', 6: 'a2', 7: 'a3', 30: 's8'}


def r(i):
    return R[i] if 0 <= i < 8 else 'r%d' % i


def g(i):
    return GPR.get(i & 31, 'r%d' % (i & 31))


def sgn(v, bit):
    v &= (1 << (bit + 1)) - 1
    return v - (1 << (bit + 1)) if v & (1 << bit) else v


def imm15(op):
    return sgn((op & 0x1F) | (((op >> 21) & 0x3F) << 5) | (((op >> 16) & 0x1F) << 11), 15)


def imm15u(op):
    return (op & 0x1F) | (((op >> 21) & 0x3F) << 5) | (((op >> 16) & 0x1F) << 11)


def decode_ext(op, pc, base_ea):
    """op = 32-bit big-endian word (prefix | halfword)"""
    lo = (op >> 11) & 0x1F
    if lo == 0x0:  # ADDIUSP
        rx = (op >> 8) & 7
        return 'addiusp %s,%s,%d' % (r(rx), 'sp', imm15(op))
    if lo == 0x2:
        off = imm15(op) << 1
        return 'b 0x%08x' % ((pc + 4 + off) & 0xffffffff)
    if lo == 0x4:
        off = imm15(op) << 1
        return 'beqz %s,0x%08x' % (r((op >> 8) & 7), (pc + 4 + off) & 0xffffffff)
    if lo == 0x5:
        off = imm15(op) << 1
        return 'bnez %s,0x%08x' % (r((op >> 8) & 7), (pc + 4 + off) & 0xffffffff)
    if lo == 0x6:  # SHIFT (extended)
        return _shift(op, True)
    if lo == 0x7:
        return _lb_sb_fp(op, True)
    if lo == 0x8:  # RRI-A
        ry = (op >> 5) & 7; rx = (op >> 8) & 7
        imm = sgn((op & 0xF) | (((op >> 20) & 0x7F) << 4) | (((op >> 16) & 0xF) << 11), 14)
        return 'addiu %s,%s,%d' % (r(ry), r(rx), imm)
    if lo == 0x9:  # ADDIU8 ext
        sub = (op >> 5) & 7
        if sub == 0:
            return 'addiu %s,%d' % (r((op >> 8) & 7), imm15(op))
        if sub == 2:
            return 'addmiu %s,%d' % (r((op >> 8) & 7), imm15u(op))
        nm = {4: 'andi', 5: 'ori', 6: 'xori', 7: 'lui'}.get(sub)
        if nm:
            return '%s %s,0x%x' % (nm, r((op >> 8) & 7), imm15u(op))
        return 'unk_ext_addiu8_%08x' % op
    if lo == 0xA:
        return 'slti %s,%d' % (r((op >> 8) & 7), imm15(op))
    if lo == 0xB:
        return 'sltiu %s,%d' % (r((op >> 8) & 7), imm15(op))
    if lo == 0xC:
        return _i8(op, True, pc)
    if lo == 0xD:
        return 'li %s,0x%x' % (r((op >> 8) & 7), imm15u(op))
    if lo == 0xE:
        return 'cmpi %s,0x%x' % (r((op >> 8) & 7), imm15u(op))
    if lo == 0xF:
        return _lb_sb_sp(op, True)
    if lo == 0x10:
        return _lb_sb(op, True)
    if lo == 0x11:
        return _lh_u(op, True, 'lh')
    if lo == 0x12:
        return _lw_sw_sp(op, True)
    if lo == 0x13:
        return _lw_sw(op, True)
    if lo == 0x14:
        return _lbu(op, True)
    if lo == 0x15:
        return _lh_u(op, True, 'lhu')
    if lo == 0x17:
        return _fp_sp_h(op, True)
    if lo == 0x18:
        return _lb_sb(op, True)
    if lo == 0x19:
        return _lh_u(op, True, 'sh')
    if lo == 0x1A:
        return _lw_sw_sp(op, True)
    if lo == 0x1B:
        return _lw_sw(op, True)
    if lo == 0x1D:
        return _extend_rr(op)
    if lo == 0x1F:
        return _special(op, True, pc)
    return 'unk_e_%08x' % op


def _shift(op, ext):
    sub = op & 7
    if sub in (0, 4):
        nm = 'sll'
    elif sub in (1, 5):
        nm = 'mfc0' if sub == 1 else 'mtc0'
    elif sub in (2, 6):
        nm = 'srl'
    elif sub in (3, 7):
        nm = 'sra'
    else:
        return 'unk_shift_%04x' % op
    if nm in ('sll', 'srl', 'sra'):
        rx = (op >> 8) & 7; ry = (op >> 5) & 7
        if ext:
            sh = (op >> 22) & 0x1F
        else:
            sh = (op >> 2) & 7
            if sh == 0: sh = 8
        return '%s %s,%s,%d' % (nm, r(rx), r(ry), sh)
    # mfc0/mtc0: 2-byte only per plugin
    ry = (op >> 8) & 7; rx = (op >> 3) & 0x1F
    return '%s %s,cp0[%d]' % (nm, r(ry), rx)


def _lb_sb(op, ext):
    nm = 'sb' if (op >> 14) & 1 else 'lb'
    ry = (op >> 5) & 7; base = (op >> 8) & 7
    off = imm15(op) if ext else (op & 0x1F)
    return '%s %s,0x%x(%s)' % (nm, r(ry), off & 0xffffffff, r(base))


def _lb_sb_sp(op, ext):
    nm = 'sb' if (op >> 7) & 1 else 'lb'
    ry = (op >> 8) & 7
    off = imm15(op) if ext else (op & 0x7F)
    return '%s %s,0x%x(sp)' % (nm, r(ry), off & 0xffffffff)


def _lb_sb_fp(op, ext):
    nm = 'sb' if (op >> 7) & 1 else 'lb'
    ry = (op >> 8) & 7
    off = imm15(op) if ext else (op & 0x7F)
    return '%s %s,0x%x(s8)' % (nm, r(ry), off & 0xffffffff)


def _lh_u(op, ext, nm):
    ry = (op >> 5) & 7; base = (op >> 8) & 7
    off = imm15(op) if ext else ((op & 0x1F) << 1)
    return '%s %s,0x%x(%s)' % (nm, r(ry), off & 0xffffffff, r(base))


def _lw_sw(op, ext):
    nm = 'sw' if (op >> 14) & 1 else 'lw'
    ry = (op >> 5) & 7; base = (op >> 8) & 7
    off = imm15(op) if ext else ((op & 0x1F) << 2)
    return '%s %s,0x%x(%s)' % (nm, r(ry), off & 0xffffffff, r(base))


def _lw_sw_sp(op, ext):
    nm = 'swsp' if (op >> 14) & 1 else 'lwsp'
    rx = (op >> 8) & 7
    off = imm15(op) if ext else ((op & 0xFF) << 2)
    return '%s %s,0x%x(sp)' % (nm, r(rx), off & 0xffffffff)


def _fp_sp_h(op, ext):
    nm = 'sh' if (op >> 7) & 1 else 'lh'
    ry = (op >> 8) & 7
    off = imm15(op) if ext else (op & 0x7E)
    breg = 's8' if (op & 1) else 'sp'
    return '%s %s,0x%x(%s)' % (nm, r(ry), off & 0xffffffff, breg)


def _lbu(op, ext):
    ry = (op >> 5) & 7; base = (op >> 8) & 7
    off = imm15(op) if ext else (op & 0x1F)
    return 'lbu %s,0x%x(%s)' % (r(ry), off & 0xffffffff, r(base))


def _special(op, ext, pc):
    sub = (op >> 8) & 7
    pos3 = (op >> 5) & 7
    base = (op >> 19) & 3
    if ext:
        off = (op & 0x1F) | (((op >> 21) & 0x3F) << 5)
        if sub in (0, 1, 2, 3, 5):
            off |= (((op >> 16) & 3) << 11)
            if base == 0:
                off = sgn(off, 15)
            breg = {0: 'r0', 1: 'gp', 2: 'sp', 3: 's8'}[base]
        else:
            breg = 's8'
    else:
        off = op & 0x1F
        breg = 's8'
    if sub in (0, 1, 2, 3, 5):
        nm = {0: 'btst', 1: 'bclr', 2: 'bset', 3: 'bins', 5: 'bext'}[sub]
        return '%s bit%d,0x%x(%s)' % (nm, pos3, off & 0xffffffff, breg)
    if sub == 4:
        if ext:
            off = imm15(op) << 1
            tgt = pc + 4 + off
        else:
            off = sgn(op & 0xFF, 7) << 1
            tgt = pc + 2 + off
        return 'bal 0x%08x' % (tgt & 0xffffffff)
    if sub == 6:
        return 'lwfp %s,0x%x(s8)' % (r((op >> 5) & 7), off & 0xffffffff)
    if sub == 7:
        return 'swfp %s,0x%x(s8)' % (r((op >> 5) & 7), off & 0xffffffff)
    return 'unk_sp_%04x' % op


def _extend_rr(op):
    f = op & 0x1F
    ry = (op >> 8) & 7; rx = (op >> 5) & 7
    if f == 7:
        return 'bfins %s,%s,%d,%d' % (r(ry), r(rx), (op >> 21) & 0x1F, (op >> 16) & 0x1F)
    if f == 0xF:
        return 'sync'
    if f == 0x18:
        return 'eret'
    return 'unk_er_%08x' % op


def _mov32r(op):
    rz = op & 7; r32 = (op >> 3) & 0x1F
    if r32 == 0:
        return 'nop'
    return 'mov32r %s,%s' % (g(MOVE_T[r32]), r(rz))


def _i8(op, ext, pc):
    sub = (op >> 8) & 7
    if sub in (0, 1):
        off = (imm15(op) << 1) if ext else (sgn(op & 0xFF, 7) << 1)
        nm = 'bteqz' if sub == 0 else 'btnez'
        return '%s 0x%08x' % (nm, (pc + 2 + (2 if ext else 0) + off) & 0xffffffff)
    if sub == 2:
        return 'swrasp'
    if sub == 3:
        off = imm15(op) if ext else (sgn(op & 0xFF, 7) << 3)
        return 'adjsp %d' % off
    if sub == 4:
        nm = 'save' if (op >> 7) & 1 else 'restore'
        fs = ((op & 0xF) | (((op >> 20) & 0xF) << 4)) << 3 if ext else (op & 0xF) << 3
        if ext:
            mask = (op >> 12) & 0xFF if nm == 'save' else (op >> 12) & 0xFF
        else:
            mask = (op >> 4) & 0x7
        return '%s 0x%x' % (nm, fs)
    if sub == 5:
        return _mov32r(op)
    if sub == 6:
        off = imm15(op) if ext else (sgn(op & 0xFF, 7) << 2)
        return 'adjfp %d' % off
    if sub == 7:
        r32 = op & 0x1F
        return 'movr32 %s,%s' % (r((op >> 5) & 7), g(r32))
    return 'unk_i8_%04x' % op


def _jal(op, pc):
    isx = (op >> 26) & 1
    off = ((op & 0xFFFF) | (((op >> 21) & 0x1F) << 16) | (((op >> 16) & 0x1F) << 21)) << 2
    tgt = ((pc + 4) & 0xF0000000) | off
    return '%s 0x%08x' % ('jalx' if isx else 'jal', tgt)


def _rr(op, pc):
    f = op & 0x1F
    rx = (op >> 8) & 7; ry = (op >> 5) & 7
    if f == 0:
        sub = (op >> 5) & 7
        if sub == 0: return 'jr %s' % r((op >> 8) & 7)
        if sub == 1: return 'jr ra'
        if sub == 2: return 'jalr ra,%s' % r((op >> 8) & 7)
        if sub == 4: return 'jrc %s' % r((op >> 8) & 7)
        if sub == 5: return 'jrc ra'
        if sub == 6: return 'jalrc ra,%s' % r((op >> 8) & 7)
        return 'unk_rr0_%04x' % op
    m2 = {2: 'slt', 3: 'sltu', 4: 'sllv', 6: 'slrv', 7: 'srav', 0x16: 'madd', 0x17: 'maddu',
          0x18: 'mult', 0x19: 'multu', 0x1A: 'div', 0x1B: 'divu', 0x1E: 'dive', 0x1F: 'diveu'}
    if f in m2:
        return '%s %s,%s' % (m2[f], r(rx), r(ry))
    if f == 5:
        return 'break %d' % ((op >> 5) & 0x3F)
    if f == 8:
        # TX19A MOVFP r32: fp(s8) <- GPR[r32]; r32 is a 5-bit GPR number in bits 9..5
        # (bit10 is fixed 1 in the opcode).  Vendor IDA plugin only read 3 bits,
        # which is why older dumps misleadingly showed "movfp a1/a2/a3".
        return 'movfp %s' % g((op >> 5) & 0x1F)
    if f == 0xA: return 'cmp %s,%s' % (r(rx), r(ry))
    if f == 0xB: return 'neg %s,%s' % (r(rx), r(ry))
    if f == 0xC: return 'and %s,%s' % (r(rx), r(ry))
    if f == 0xD: return 'or %s,%s' % (r(rx), r(ry))
    if f == 0xE: return 'xor %s,%s' % (r(rx), r(ry))
    if f == 0xF: return 'not %s,%s' % (r(rx), r(ry))
    if f == 0x10: return 'mfhi %s' % r(rx)
    if f == 0x11:
        nm = {0: 'zeb', 1: 'zeh', 4: 'seb', 5: 'seh'}.get((op >> 5) & 7)
        return ('%s %s' % (nm, r(rx))) if nm else 'unk_cvt_%04x' % op
    if f == 0x12: return 'mflo %s' % r(rx)
    if f == 0x14: return 'sadd %s,%s,%s' % (r(ry), r(rx), r(ry))
    if f == 0x15: return 'ssub %s,%s,%s' % (r(ry), r(rx), r(ry))
    if f == 0x1C: return 'mult %s,%s,%s' % (r(ry), r(rx), r(ry))
    if f == 0x1D: return 'multu %s,%s,%s' % (r(ry), r(rx), r(ry))
    return 'unk_rr_%04x' % op


def _rrr(op):
    opc = (op & 3) | (((op >> 7) & 1) << 2)
    rz, ry, rx = (op >> 2) & 7, (op >> 5) & 7, (op >> 8) & 7
    sa = (op >> 2) & 0x1F
    if opc in (1, 5):
        return 'addu %s,%s,%s' % (r(rz), r(rx), r(ry))
    if opc in (3, 7):
        return 'subu %s,%s,%s' % (r(rz), r(rx), r(ry))
    if opc == 2:
        return ('sra %s,%d' % (r((op >> 8) & 7), sa)) if sa else ('mthi %s' % r((op >> 8) & 7))
    if opc == 4:
        if sa: return 'sll %s,%d' % (r((op >> 8) & 7), sa)
        d = (op >> 8) & 3
        return {0: 'di', 1: 'ei'}.get(d, 'unk_rrr_%04x' % op)
    if opc == 6:
        return ('srl %s,%d' % (r((op >> 8) & 7), sa)) if sa else ('mtlo %s' % r((op >> 8) & 7))
    return 'unk_rrr_%04x' % op


def decode(buf, off, base=0xBFC00000):
    """Return (size, text) for instruction at buf[off], running at base+off."""
    pc = base + off
    hw = (buf[off] << 8) | buf[off + 1]
    if (hw & 0xF800) == 0xF000:  # EXTEND
        if off + 4 > len(buf):
            return 2, 'trunc_%04x' % hw
        op = (buf[off] << 24) | (buf[off + 1] << 16) | (buf[off + 2] << 8) | buf[off + 3]
        return 4, decode_ext(op, pc, base + off + 4)
    lo = (hw >> 11) & 0x1F
    if lo == 0x0:
        return 2, 'addiusp %s,%s,%d' % (r((hw >> 8) & 7), 'sp', (hw & 0xFF) << 2)
    if lo == 0x2:
        return 2, 'b 0x%08x' % ((pc + 2 + (sgn(hw & 0x7FF, 10) << 1)) & 0xffffffff)
    if lo == 0x3:
        op = (buf[off] << 24) | (buf[off + 1] << 16) | (buf[off + 2] << 8) | buf[off + 3]
        return 4, _jal(op, pc)
    if lo == 0x4:
        return 2, 'beqz %s,0x%08x' % (r((hw >> 8) & 7), (pc + 2 + (sgn(hw & 0xFF, 7) << 1)) & 0xffffffff)
    if lo == 0x5:
        return 2, 'bnez %s,0x%08x' % (r((hw >> 8) & 7), (pc + 2 + (sgn(hw & 0xFF, 7) << 1)) & 0xffffffff)
    if lo == 0x6:
        return 2, _shift(hw, False)
    if lo == 0x7:
        return 2, _lb_sb_fp(hw, False)
    if lo == 0x8:
        ry = (hw >> 5) & 7; rx = (hw >> 8) & 7
        return 2, 'addiu %s,%s,%d' % (r(ry), r(rx), sgn(hw & 0xF, 3))
    if lo == 0x9:
        return 2, 'li %s,0x%x' % (r((hw >> 8) & 7), hw & 0xFF)
    if lo == 0xA:
        return 2, 'slti %s,%d' % (r((hw >> 8) & 7), sgn(hw & 0xFF, 7))
    if lo == 0xB:
        return 2, 'sltiu %s,%d' % (r((hw >> 8) & 7), sgn(hw & 0xFF, 7))
    if lo == 0xC:
        return 2, _i8(hw, False, pc)
    if lo == 0xD:
        return 2, 'li %s,0x%x' % (r((hw >> 8) & 7), hw & 0xFF)
    if lo == 0xE:
        return 2, 'cmpi %s,0x%x' % (r((hw >> 8) & 7), hw & 0xFF)
    if lo == 0xF:
        return 2, _lb_sb_sp(hw, False)
    if lo == 0x10:
        return 2, _lb_sb(hw, False)
    if lo == 0x11:
        return 2, _lh_u(hw, False, 'lh')
    if lo == 0x12:
        return 2, _lw_sw_sp(hw, False)
    if lo == 0x13:
        return 2, _lw_sw(hw, False)
    if lo == 0x14:
        return 2, _lbu(hw, False)
    if lo == 0x15:
        return 2, _lh_u(hw, False, 'lhu')
    if lo == 0x17:
        return 2, _fp_sp_h(hw, False)
    if lo == 0x18:
        return 2, _lb_sb(hw, False)
    if lo == 0x19:
        return 2, _lh_u(hw, False, 'sh')
    if lo == 0x1A:
        return 2, _lw_sw_sp(hw, False)
    if lo == 0x1B:
        return 2, _lw_sw(hw, False)
    if lo == 0x1C:
        return 2, _rrr(hw)
    if lo == 0x1D:
        return 2, _rr(hw, pc)
    if lo == 0x1F:
        return 2, _special(hw, False, pc)
    return 2, 'unk_n_%04x' % hw
