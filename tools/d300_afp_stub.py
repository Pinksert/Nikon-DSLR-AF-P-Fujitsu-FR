#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
D300 A (A3000111.bin) AF-P minimal stub builder.

Patches the Fujitsu-FR A image with 0xEF / 0xB6 / 0xC8 stubs placed in the
0xFF cave starting at VA 0x0F5A34 (file offset 0x75A34), hooks the D300
E7/C2 command constructors and the 0xC2 read-back scatter entry, and
recomputes CRC-16/XMODEM (binascii.crc_hqx(data[:-2], 0)).

Layout of the stub area (VA = BASE_A + file_off):
  0x0F5A34 : C8 read-back destination table (8 x u32, used by 0xC8 scatter)
  ...      : EF stub (hooked from E7 ctor 0x0A719A)
             C2/C8 stub (hooked from C2 ctor 0x0A7180)
             0xC2/0xC8 scatter dispatcher (hooked at 0x0A8864)
             B6 stub (replaces the 0x0A8F10 call at 0x0A6B5E)

AF-P gate used by the stubs (1:1 equivalent of D600 1.03's
`u8[0xFFFF490F] >= 3 && u8[0xFFFF4944] == 4`):
    u8[0x3F7F5] >= 3 && u8[0x3F824] == 4
where 0x3F7F5 is D300's equivalent of D600 0xFFFF490F = 0x40.rx[0]
(scatter table 0x0E66B4[0]), and 0x3F824 is D300's equivalent of D600
0xFFFF4944 (committed state committed by 0x0A82E2 from 0x45669=0x45624
after the 0x40 read-back handler; D600: 0xbfc52590 copies 0x5565->0x4944).

EF default strategy (D300 has no 0xFFFF4DCF / 0xFFFF492C / 0xFFFF492D):
    buf[0]=0xEF, buf[1]=EA-ctor result (0x0A7202), buf[2]=buf[1],
    buf[3]=0x02, buf[4]=0x00, buf[5]=0x18 (bits4:2=110 -> v0=6, bits1:0=0),
    buf[6]=0x00, tx_len=7, rx_len=0.
"""
import binascii
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d300_patch as P

BASE = 0x80000
CAVE_VA = 0x0F5A34
CAVE_OFF = CAVE_VA - BASE
CAVE_END = 0x0F8000 - BASE

# hook targets (VA)
T_E7 = 0x0A719A          # E7 ctor: span 12 bytes, resume 0x0A71A6
RESUME_E7 = 0x0A71A6
T_C2 = 0x0A7180          # C2 ctor: span 10 bytes, resume 0x0A718A
RESUME_C2 = 0x0A718A
T_SCAT = 0x0A8864        # C2 read-back compare (6 bytes: ldi8/cmp/bne)
ORIG_C2_SCAT = 0x0A886A  # original C2 scatter loop
OTHER_SCAT = 0x0A8898    # continue with C5 check
T_B6 = 0x0A6B5E          # ldi20 r12,0xa8f10 ; call @r12  (6 bytes)
A8F10 = 0x0A8F10
EA_CTOR = 0x0A7202

# D300 lens protocol fields
BUF = 0x4562C
TX_LEN = 0x45622
RX_LEN = 0x45623
GATE_BYTE = 0x3F7F5      # = 0x40.rx[0] (table 0x0E66B4[0])  <-> D600 0xFFFF490F
GATE_STATE = 0x3F824     # committed mode byte               <-> D600 0xFFFF4944
C8_TABLE_VA = CAVE_VA
C8_SLOTS = [0x45680, 0x45681, 0x45682, 0x45683]  # new slots for rx[4..7]

# AF-P B6 polling state machine (D600 0xFFFF5523/0xFFFF493B model) and C8
# read-back consumption slots, all carved out of D300's unused 0x45674+ area.
POLL_STATE = 0x45684      # 0 = idle, 9 = B6/C8 polling active (<-> D600 0xFFFF5523)
POLL_FLAGS = 0x45685      # bit0 busy/active (<-> D600 0xFFFF4525 bit0); bit1 completed
POLL_COUNT = 0x45686      # remaining poll attempts (safety cap 10)
C8_CONSUMED = [0x45687, 0x45688, 0x45689, 0x4568A]  # consumed copies of rx[4..7]
POLL_MAX = 10
DELAY_FN = 0x0A8F58       # D300 delay loop (r4 counts)
TRANSPORT = 0x0A7F10      # D300 protocol transport (send + wait response)
RESP_DISPATCH = 0x0A8450  # D300 response scatter dispatcher
PREP_418 = 0x0A7BBC       # D300 0x41834/0x41836 timing/state prepare
B6_DELAY = 0x187          # 5 ms class delay in D300 units (10 x = 0xF43 = 50 ms)
C8_POLL_DELAY = 0xF43     # 50 ms between C8 polls

# EF defaults
EF_BUF3 = 0x02
EF_BUF4 = 0x00
EF_BUF5 = 0x18           # bits4:2 = 110 (v0=6), bits1:0 = 00


class Asm:
    """Tiny FR assembler: only the instructions used by the stubs."""
    def __init__(self, base):
        self.base = base
        self.b = bytearray()
        self.labels = {}
        self.fix = []          # (off, opword, label)

    def pc(self):
        return self.base + len(self.b)

    def label(self, name):
        self.labels[name] = self.pc()

    def emit(self, data):
        self.b += data

    # --- instructions ---
    def ldi8(self, reg, imm):
        self.emit(P.ldi8(reg, imm))

    def ldi20(self, reg, imm):
        self.emit(P.ldi20(reg, imm))

    def ldub(self, base, dst):
        self.emit(struct.pack('>H', 0x0600 | (base << 4) | dst))

    def stb(self, base, src):
        self.emit(P.stb(base, src))

    def cmpi(self, imm, reg):
        assert 0 <= imm < 16
        self.emit(struct.pack('>H', 0xA800 | (imm << 4) | reg))

    def cmp(self, rj, ri):
        self.emit(struct.pack('>H', 0xAA00 | (rj << 4) | ri))

    def btstl(self, u4, reg):
        """BTSTL #u4, @reg (tests bit u4 of the byte at [reg])."""
        assert 0 <= u4 < 16
        self.emit(struct.pack('>H', 0x8800 | (u4 << 4) | reg))

    def add2(self, raw4, reg):
        """ADD2 #signed4, reg (raw4 = two's-complement 4-bit immediate)."""
        self.emit(struct.pack('>H', 0xA500 | ((raw4 & 0xF) << 4) | reg))

    def bcc(self, op, label):
        """op = 0xE000|cc<<8 (e.g. 0xE2 beq, 0xE3 bne, 0xEA blt)."""
        self.fix.append((len(self.b), op, label))
        self.emit(b'\x00\x00')

    def beq(self, label):
        self.bcc(0xE200, label)

    def bne(self, label):
        self.bcc(0xE300, label)

    def blt(self, label):
        self.bcc(0xEA00, label)

    def bge(self, label):
        self.bcc(0xEB00, label)

    def bra(self, label):
        self.bcc(0xE000, label)

    def ret(self):
        self.emit(P.ret())

    def jmp_reg(self, r):
        self.emit(P.jmp_reg(r))

    def call_reg(self, r):
        self.emit(P.call_reg(r))

    def st_r(self, r):
        self.emit(struct.pack('>H', 0x1700 | r))

    def ld_r(self, r):
        self.emit(struct.pack('>H', 0x0700 | r))

    def st_rp(self):
        self.emit(P.st_push_rp())

    def ld_rp(self):
        self.emit(P.ld_pop_rp())

    def jump_abs(self, target, reg=12):
        self.ldi20(reg, target)
        self.jmp_reg(reg)

    def call_abs(self, target, reg=12):
        self.ldi20(reg, target)
        self.call_reg(reg)

    def resolve(self):
        for off, op, label in self.fix:
            addr = self.base + off
            tgt = self.labels[label]
            disp = (tgt - (addr + 2)) // 2
            assert -128 <= disp <= 127, (label, disp)
            self.b[off:off + 2] = struct.pack('>H', op | (disp & 0xFF))


def build_stubs(orig):
    asm = Asm(CAVE_VA)
    # 0x0F5A34: C8 scatter destination table (8 entries)
    asm.label('c8_table')
    table = [0x3F812, 0x3F813, 0x45621, 0x3F814] + C8_SLOTS
    assert len(table) == 8
    asm.emit(b''.join(struct.pack('>I', x) for x in table))

    # ---------------- EF stub (hook 0x0A719A, E7 ctor) ----------------
    asm.label('ef_stub')
    asm.ld_r(12)                         # restore r12 saved by trampoline
    asm.ldi20(1, GATE_BYTE)
    asm.ldub(1, 0)                       # r0 = u8[0x3F7F5] (0x40.rx[0])
    asm.cmpi(3, 0)
    asm.blt('ef_fallback')
    asm.ldi20(1, GATE_STATE)
    asm.ldub(1, 0)                       # r0 = u8[0x3F824] (committed mode byte)
    asm.cmpi(4, 0)
    asm.bne('ef_fallback')
    # gate true -> EF frame
    asm.st_rp()                          # save caller RP around EA ctor call
    asm.ldi20(12, EA_CTOR)
    asm.call_reg(12)                     # 0xEA ctor -> buf[1]
    asm.ld_rp()                          # restore RP
    asm.ldi20(12, BUF)
    asm.ldi8(0, 0xEF)
    asm.stb(12, 0)                       # buf[0] = 0xEF
    asm.ldi20(12, BUF + 1)
    asm.ldub(12, 1)                      # r1 = buf[1]
    asm.ldi20(12, BUF + 2)
    asm.stb(12, 1)                       # buf[2] = buf[1]
    asm.ldi20(12, BUF + 3)
    asm.ldi8(0, EF_BUF3)
    asm.stb(12, 0)                       # buf[3] = 0x02
    asm.ldi20(12, BUF + 4)
    asm.ldi8(0, EF_BUF4)
    asm.stb(12, 0)                       # buf[4] = 0x00
    asm.ldi20(12, BUF + 5)
    asm.ldi8(0, EF_BUF5)
    asm.stb(12, 0)                       # buf[5] = 0x18
    asm.ldi20(12, BUF + 6)
    asm.ldi8(0, 0x00)
    asm.stb(12, 0)                       # buf[6] = 0x00
    asm.ldi20(12, TX_LEN)
    asm.ldi8(0, 7)
    asm.stb(12, 0)                       # tx_len = 7
    asm.ldi20(12, RX_LEN)
    asm.ldi8(0, 0)
    asm.stb(12, 0)                       # rx_len = 0
    asm.ret()

    asm.label('ef_fallback')
    # replay original 0x0A719A..0x0A71A5 (relocated 12 bytes)
    asm.ldi20(6, BUF)                    # 0A719A: ldi20 0x4562c,r6
    asm.ldi8(0, 0xE7)                    # 0A719E: ldi8 0xe7,r0
    asm.stb(6, 0)                        # 0A71A0: stb r0,@r6
    asm.ldi20(12, TX_LEN)                # 0A71A2: ldi20 0x45622,r12
    asm.jump_abs(RESUME_E7, reg=13)   # r13 scratch: r12 must stay 0x45622 for the replay

    # ---------------- C2/C8 stub (hook 0x0A7180, C2 ctor) ----------------
    asm.label('c2c8_stub')
    asm.ld_r(12)
    asm.ldi20(1, GATE_BYTE)
    asm.ldub(1, 0)
    asm.cmpi(3, 0)
    asm.blt('c2_fallback')
    asm.ldi20(1, GATE_STATE)
    asm.ldub(1, 0)
    asm.cmpi(4, 0)
    asm.bne('c2_fallback')
    # gate true -> C8 frame (tx=1, rx=8)
    asm.ldi20(12, BUF)
    asm.ldi8(0, 0xC8)
    asm.stb(12, 0)
    asm.ldi20(12, TX_LEN)
    asm.ldi8(0, 1)
    asm.stb(12, 0)
    asm.ldi20(12, RX_LEN)
    asm.ldi8(0, 8)
    asm.stb(12, 0)
    asm.ret()

    asm.label('c2_fallback')
    # replay original 0x0A7180..0x0A7189 (10 bytes)
    asm.ldi8(0, 0xC2)                    # 0A7180: ldi8 0xc2,r0
    asm.ldi20(12, BUF)                   # 0A7182: ldi20 0x4562c,r12
    asm.stb(12, 0)                       # 0A7186: stb r0,@r12
    asm.ldi8(0, 1)                       # 0A7188: ldi8 1,r0
    asm.jump_abs(RESUME_C2)

    # ---------------- read-back scatter dispatcher (hook 0x0A8864) ----------------
    asm.label('scat_stub')
    asm.ldi8(1, 0xC2)
    asm.cmp(1, 0)
    asm.beq('scat_c2')
    asm.ldi8(1, 0xC8)
    asm.cmp(1, 0)
    asm.beq('scat_c8')
    asm.jump_abs(OTHER_SCAT)

    asm.label('scat_c2')
    asm.jump_abs(ORIG_C2_SCAT)

    asm.label('scat_c8')
    # exact copy of D300's C2 scatter (0x0A886A..0x0A8897, 46 bytes) with the
    # table pointer at +0x10 replaced by C8_TABLE_VA; relative bgt/blt stay valid
    orig = bytes(orig[0x0A886A - BASE:0x0A8898 - BASE])
    assert len(orig) == 46 and orig[:14] == bytes.fromhex('0660c004a800ed039bac89c8970c')
    assert orig[0x10:0x14] == bytes.fromhex('9bed66f0')  # ldi20 0xe66f0,r13
    blk = bytearray(orig)
    blk[0x10:0x14] = P.ldi20(13, C8_TABLE_VA)
    asm.emit(bytes(blk))

    # ---------------- B6 stub (hooked from 0x0A6B5E) ----------------
    # Gate false: original behaviour (call 0x0A8F10, i.e. E7 path).
    # Gate true:  B6 frame -> state=9/flags bit0 -> delay 5ms -> 0x0A7BBC ->
    #             0x0A7F10(B6) -> poll loop { build C8(tx=1,rx=8), delay 50ms,
    #             0x0A7F10(C8), 0x0A8450 scatter, consume rx[4..7] } until
    #             rx[6] bit0 (D600 0xFFFF493B bit0) or 10 attempts/timeout;
    #             then continue the original 0x0A8F10 call.
    asm.label('b6_stub')
    asm.st_rp()                          # save return addr (0x0A6B64)
    asm.ldi20(1, GATE_BYTE)
    asm.ldub(1, 0)
    asm.cmpi(3, 0)
    asm.blt('b6_gate_false')
    asm.ldi20(1, GATE_STATE)
    asm.ldub(1, 0)
    asm.cmpi(4, 0)
    asm.bne('b6_gate_false')
    asm.bra('b6_active')
    asm.label('b6_gate_false')
    asm.ldi20(12, A8F10)
    asm.call_reg(12)                     # original E7 gate call
    asm.ld_rp()
    asm.ret()

    asm.label('b6_active')
    # B6 frame buf=[0xB6,0,0], tx=3, rx=0
    asm.ldi20(12, BUF)
    asm.ldi8(0, 0xB6)
    asm.stb(12, 0)
    asm.ldi20(12, BUF + 1)
    asm.ldi8(0, 0x00)
    asm.stb(12, 0)
    asm.ldi20(12, BUF + 2)
    asm.ldi8(0, 0x00)
    asm.stb(12, 0)
    asm.ldi20(12, TX_LEN)
    asm.ldi8(0, 3)
    asm.stb(12, 0)
    asm.ldi20(12, RX_LEN)
    asm.ldi8(0, 0)
    asm.stb(12, 0)
    # poll state: POLL_STATE=9, POLL_FLAGS=1 (busy), POLL_COUNT=POLL_MAX
    asm.ldi20(0, POLL_STATE)
    asm.ldi8(1, 9)
    asm.stb(0, 1)
    asm.ldi20(0, POLL_FLAGS)
    asm.ldi8(1, 1)
    asm.stb(0, 1)
    asm.ldi20(0, POLL_COUNT)
    asm.ldi8(1, POLL_MAX)
    asm.stb(0, 1)
    # clear consumed status slots (0x45687..0x4568A)
    for _slot in C8_CONSUMED:
        asm.ldi20(0, _slot)
        asm.ldi8(1, 0)
        asm.stb(0, 1)
    # 5 ms delay, then prepare and send B6
    asm.ldi20(4, B6_DELAY)
    asm.call_abs(DELAY_FN)
    asm.ldi20(12, PREP_418)
    asm.call_reg(12)
    asm.ldi20(12, TRANSPORT)
    asm.call_reg(12)

    # ---- poll loop ----
    asm.label('b6_poll_loop')
    asm.ldi20(0, POLL_STATE)
    asm.ldub(0, 0)
    asm.cmpi(0, 0)
    asm.bne('b6_poll_body')               # short forward over inline exit
    # state==0: finish by calling original 0x0A8F10 and return
    asm.ldi20(12, A8F10)
    asm.call_reg(12)
    asm.ld_rp()
    asm.ret()

    asm.label('b6_poll_body')
    # C8 frame buf=[0xC8], tx=1, rx=8
    asm.ldi20(12, BUF)
    asm.ldi8(0, 0xC8)
    asm.stb(12, 0)
    asm.ldi20(12, TX_LEN)
    asm.ldi8(0, 1)
    asm.stb(12, 0)
    asm.ldi20(12, RX_LEN)
    asm.ldi8(0, 8)
    asm.stb(12, 0)
    # 50 ms poll interval
    asm.ldi20(4, C8_POLL_DELAY)
    asm.call_abs(DELAY_FN)
    # transport C8; r4!=0 -> skip dispatch/consume (same as D600 bfc53500)
    asm.ldi20(12, TRANSPORT)
    asm.call_reg(12)
    asm.cmpi(0, 4)
    asm.bne('b6_poll_after_consume')
    # response scatter through D300's real dispatcher (0x45627 cmd/rx buffer)
    asm.ldi20(12, RESP_DISPATCH)
    asm.call_reg(12)
    # consume C8 rx[4..7] (raw slots 0x45680..0x45683) into C8_CONSUMED
    for src, dst in zip(C8_SLOTS, C8_CONSUMED):
        asm.ldi20(0, src)
        asm.ldub(0, 1)
        asm.ldi20(12, dst)
        asm.stb(12, 1)
    # completion = consumed rx[6] (C8_CONSUMED[2]) bit0, D600 0xFFFF493B bit0
    asm.ldi20(0, C8_CONSUMED[2])
    asm.btstl(1, 0)
    asm.beq('b6_poll_skip_complete')
    # complete: clear raw rx[6], POLL_STATE=0, POLL_FLAGS=2 (done)
    asm.ldi20(0, C8_SLOTS[2])
    asm.ldi8(1, 0)
    asm.stb(0, 1)
    asm.ldi20(0, POLL_STATE)
    asm.ldi8(1, 0)
    asm.stb(0, 1)
    asm.ldi20(0, POLL_FLAGS)
    asm.ldi8(1, 2)
    asm.stb(0, 1)
    asm.label('b6_poll_skip_complete')

    asm.label('b6_poll_after_consume')
    # decrement POLL_COUNT; zero -> timeout: POLL_STATE=0, POLL_FLAGS=0
    asm.ldi20(0, POLL_COUNT)
    asm.ldub(0, 1)
    asm.add2(15, 1)                       # r1 -= 1
    asm.stb(0, 1)
    asm.cmpi(0, 1)
    asm.bne('b6_poll_back')
    asm.ldi20(0, POLL_STATE)
    asm.ldi8(1, 0)
    asm.stb(0, 1)
    asm.ldi20(0, POLL_FLAGS)
    asm.ldi8(1, 0)
    asm.stb(0, 1)
    asm.label('b6_poll_back')
    asm.jump_abs(asm.labels['b6_poll_loop'], reg=13)

    asm.resolve()
    return asm


def default_src():
    """Locate the stock A3000111.bin in either the local work tree or the repo."""
    here = os.path.dirname(os.path.abspath(__file__))
    cands = [
        os.environ.get('D300_A_IMAGE', ''),
        os.path.join(here, '..', 'd300_repo', 'A3000111.bin'),
        os.path.join(here, '..', 'firmware', 'D300', 'A3000111.bin'),
        os.path.join(here, '..', '..', 'firmware', 'D300', 'A3000111.bin'),
    ]
    for c in cands:
        if c and os.path.isfile(c):
            return os.path.normpath(c)
    raise SystemExit('A3000111.bin not found; pass --src (tried: %s)' % ', '.join(x for x in cands if x))


def make_image(src_path, out_path):
    d = bytearray(open(src_path, 'rb').read())
    assert len(d) == 0x80002, len(d)
    assert binascii.crc_hqx(bytes(d[:-2]), 0) == struct.unpack('>H', d[-2:])[0], 'source CRC mismatch'
    orig = bytes(d)

    # sanity: expected original bytes at the hook points
    assert d[T_E7 - BASE:T_E7 - BASE + 12] == bytes.fromhex('9b46562cce7016609b4c5622'), d[T_E7 - BASE:T_E7 - BASE + 12].hex()
    assert d[T_C2 - BASE:T_C2 - BASE + 10] == bytes.fromhex('cc209b4c562c16c0c010'), d[T_C2 - BASE:T_C2 - BASE + 10].hex()
    assert d[T_SCAT - BASE:T_SCAT - BASE + 6] == bytes.fromhex('cc21aa10e317'), d[T_SCAT - BASE:T_SCAT - BASE + 6].hex()
    assert d[T_B6 - BASE:T_B6 - BASE + 6] == bytes.fromhex('9bac8f10971c'), d[T_B6 - BASE:T_B6 - BASE + 6].hex()
    # cave must be 0xFF
    assert all(x == 0xFF for x in d[CAVE_OFF:CAVE_END]), 'cave not empty 0xFF'

    asm = build_stubs(orig)
    cave = bytes(asm.b)
    assert len(cave) < CAVE_END - CAVE_OFF
    d[CAVE_OFF:CAVE_OFF + len(cave)] = cave

    def tramp(to_va, span):
        code = bytes.fromhex('170c') + P.ldi32(12, to_va) + P.jmp_reg(12)  # ST r12,@-R15; LDI:32 r12; JMP @r12
        assert len(code) == 10 and len(code) <= span
        code += P.nop() * ((span - len(code)) // 2)
        return code

    ef_va = asm.labels['ef_stub']
    c2_va = asm.labels['c2c8_stub']
    scat_va = asm.labels['scat_stub']
    b6_va = asm.labels['b6_stub']

    d[T_E7 - BASE:T_E7 - BASE + 12] = tramp(ef_va, 12)
    d[T_C2 - BASE:T_C2 - BASE + 10] = tramp(c2_va, 10)
    # 0x0A8864: 6 bytes -> ldi20 r12,#scat; jmp @r12
    d[T_SCAT - BASE:T_SCAT - BASE + 6] = P.ldi20(12, scat_va) + P.jmp_reg(12)
    # 0x0A6B5E: 6 bytes -> ldi20 r12,#b6_stub; call @r12
    d[T_B6 - BASE:T_B6 - BASE + 6] = P.ldi20(12, b6_va) + P.call_reg(12)

    # recompute CRC-16/XMODEM
    crc = binascii.crc_hqx(bytes(d[:-2]), 0)
    d[-2:] = struct.pack('>H', crc)
    open(out_path, 'wb').write(bytes(d))

    return {
        'labels': dict(asm.labels),
        'length': len(cave),
        'crc': crc,
        'c8_table': [hex(x) for x in [0x3F812, 0x3F813, 0x45621, 0x3F814] + C8_SLOTS],
    }


if __name__ == '__main__':
    import argparse
    ap = argparse.ArgumentParser(description='Build D300 A AF-P minimal stub image')
    ap.add_argument('--src', default=None, help='stock A3000111.bin (default: auto-detect)')
    ap.add_argument('--out', default=None, help='output image (default: A3000111_afp.bin next to this script)')
    args = ap.parse_args()
    here = os.path.dirname(os.path.abspath(__file__))
    src = args.src or default_src()
    dst = args.out or os.path.join(here, 'A3000111_afp.bin')
    info = make_image(src, dst)
    print('src:', src)
    print('wrote', dst)
    print('stub bytes:', info['length'], ' crc:', hex(info['crc']))
    for k, v in info['labels'].items():
        print(f'  {k:12s} {v:#08x}')
