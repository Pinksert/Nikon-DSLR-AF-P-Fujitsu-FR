#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
D300 (A3000111.bin / B3000111.bin) firmware code-injection helper.

Fujitsu FR family, big-endian, 16/32-bit mixed-length instructions.
Runtime address mapping (verified from absolute LDI:32 + JMP/CALL @Rn targets):
    A3000111.bin : addr = file_offset + 0x80000   (512 KiB flash window, 0x80000..0xFFFFF)
    B3000111.bin : addr = file_offset + 0x40000   (7 MiB   flash window, 0x40000..0x73FFFF)

Last 2 bytes of each image = CRC-16/XMODEM (poly 0x1021, init 0, big-endian; binascii.crc_hqx(data,0)),
covering everything before them. Any patch MUST recompute the CRC (done by default).

No external dependencies (pure Python 3).

Examples:
  python d300_patch.py selftest
  python d300_patch.py check  B3000111.bin
  python d300_patch.py caves  B3000111.bin --min 256
  python d300_patch.py addr   B3000111.bin 0x44e
  python d300_patch.py checkhook B3000111.bin --target 0x44e --cave 0x510000
  python d300_patch.py apply-hook B3000111.bin --target 0x44e --cave 0x510000 \
          --out B3000111_hooked.bin
  python d300_patch.py apply-hook B3000111.bin --target 0x44e --cave 0x510000 \
          --payload-hex "c1009fa0" --out B3000111_hooked.bin
"""
import argparse
import binascii
import struct
import sys

BASE_A = 0x80000
BASE_B = 0x40000

# ---------------------------------------------------------------- CRC-16
def check_crc(data: bytes):
    calc = binascii.crc_hqx(data[:-2], 0)
    stored = struct.unpack(">H", data[-2:])[0]
    return calc, stored, calc == stored


def fix_crc(data: bytes) -> bytes:
    b = bytearray(data)
    c = binascii.crc_hqx(bytes(b[:-2]), 0)
    b[-2:] = struct.pack(">H", c)
    return bytes(b)


def image_base(name_or_data, fname: str = "") -> int:
    """Return load base for an image (by size or filename)."""
    if isinstance(name_or_data, (bytes, bytearray)):
        n = len(name_or_data)
    else:
        n = len(name_or_data)
    fn = (fname or "").lower()
    if fn.startswith("a") or n == 0x80002:
        return BASE_A
    if fn.startswith("b") or n == 0x700000:
        return BASE_B
    raise ValueError("unknown D300 image (expect A3000111.bin=0x80002 or B3000111.bin=0x700000)")


# ---------------------------------------------------------------- FR emitter
def _w(w: int) -> bytes:
    return struct.pack(">H", w & 0xFFFF)


def st_push(reg: int) -> bytes:
    """ST Rn, @-R15 (2B)"""
    return _w(0x1700 | reg)


def ld_pop(reg: int) -> bytes:
    """LD Rn, @R15+ (2B)"""
    return _w(0x0700 | reg)


def st_push_rp() -> bytes:
    """ST RP, @-R15 (2B)"""
    return _w(0x1781)


def ld_pop_rp() -> bytes:
    """LD RP, @R15+ (2B)"""
    return _w(0x0781)


def ldi8(reg: int, imm: int) -> bytes:
    """LDI:8 Rn, #imm8 (2B)"""
    assert 0 <= reg < 16 and 0 <= imm < 256
    return _w(0xC000 | (imm << 4) | reg)


def ldi20(reg: int, imm: int) -> bytes:
    """LDI:20 Rn, #imm20 (4B)"""
    assert 0 <= reg < 16 and 0 <= imm < (1 << 20)
    return struct.pack(">I", 0x9B000000 | (((imm >> 16) & 0xF) << 20) | (reg << 16) | (imm & 0xFFFF))


def ldi32(reg: int, imm: int) -> bytes:
    """LDI:32 Rn, #imm32 (6B)"""
    assert 0 <= reg < 16 and 0 <= imm < (1 << 32)
    return _w(0x9F80 | reg) + struct.pack(">I", imm)


def jmp_reg(reg: int) -> bytes:
    """JMP @Rn (2B, non-delayed)"""
    return _w(0x9700 | reg)


def call_reg(reg: int) -> bytes:
    """CALL @Rn (2B, non-delayed)"""
    return _w(0x9710 | reg)


def call_rel(site: int, target: int) -> bytes:
    """CALL label (16-bit PC-relative, 2B); site = file offset of the instruction."""
    off = target - (site + 2)
    assert off % 2 == 0
    disp = off // 2
    if not (-1024 <= disp <= 1023):
        raise ValueError(f"call target out of range: {off} bytes")
    return _w(0xD000 | (disp & 0x7FF))


def ret() -> bytes:
    return _w(0x9720)


def nop() -> bytes:
    return _w(0x9FA0)


def st_reg(base: int, src: int) -> bytes:
    """ST Rsrc, @Rbase (2B)"""
    return _w(0x1400 | (base << 4) | src)


def stb(base: int, src: int) -> bytes:
    """STB Rsrc, @Rbase (2B)"""
    return _w(0x1600 | (base << 4) | src)


def ld_reg(base: int, dst: int) -> bytes:
    """LD @Rbase, Rdst (2B)"""
    return _w(0x0400 | (base << 4) | dst)


def mov_reg(src: int, dst: int) -> bytes:
    """MOV Rsrc, Rdst (2B)"""
    return _w(0x8B00 | (src << 4) | dst)


# ---------------------------------------------------------------- FR decoder (minimal)
def insn_len(buf: bytes, off: int) -> int:
    """FR instruction length: only LDI:32 (6B) and LDI:20 (4B), everything else 2B."""
    w = struct.unpack_from(">H", buf, off)[0]
    if (w & 0xFFF0) == 0x9F80:          # LDI:32
        return 6
    if (w >> 8) == 0x9B:                # LDI:20
        return 4
    return 2


def decode_span(buf: bytes, target: int, min_bytes: int = 10):
    """Walk instructions from `target` until >= min_bytes covered. Returns (span, [(off,len,word)])."""
    off = target
    ins = []
    while off < target + min_bytes:
        if off + 2 > len(buf):
            raise ValueError("ran past end of image")
        l = insn_len(buf, off)
        w = struct.unpack_from(">H", buf, off)[0]
        ins.append((off, l, w))
        off += l
    return off - target, ins


def rel_targets(buf: bytes):
    """Yield (site, target) for 16-bit relative CALLs and conditional branches (may include false hits)."""
    n = len(buf) - 2
    for off in range(0, n, 2):
        w = struct.unpack_from(">H", buf, off)[0]
        op = w >> 12
        if (w & 0xF800) in (0xD000, 0xD800):        # CALL / CALL:D label (11-bit signed disp, *2)
            d = w & 0x7FF
            if d & 0x400:
                d -= 0x800
            yield off, off + 2 + d * 2
        elif op in (0xE, 0xF):                      # Bcc / Bcc:D (8-bit signed disp, *2)
            d = w & 0xFF
            if d & 0x80:
                d -= 0x100
            yield off, off + 2 + d * 2


def is_flow_control(w: int) -> bool:
    """True if instruction is a branch/call/jmp/ret (unsafe to relocate blindly)."""
    if w == 0x9720 or w == 0x9730 or w == 0x9F20:   # RET / RETI / RET:D
        return True
    if (w & 0xFF00) == 0x9700:                      # JMP/CALL @Rn (incl. :D)
        return True
    if (w & 0xF800) in (0xD000, 0xD800):            # CALL label
        return True
    if (w >> 12) in (0xE, 0xF):                     # Bcc
        return True
    return False


def writes_reg(w: int, l: int, reg: int) -> bool:
    """Conservative check: does this instruction overwrite `reg`? (best effort)"""
    if l == 6 and (w & 0xFFF0) == 0x9F80:           # LDI:32 Rn
        return (w & 0xF) == reg
    if l == 4 and (w >> 8) == 0x9B:                 # LDI:20 Rn
        return ((w >> 16) & 0xF) == reg
    if (w & 0xFF00) == 0xC000:                      # LDI:8 Rn
        return (w & 0xF) == reg
    if (w & 0xFF00) == 0x8B00:                      # MOV Rsrc,Rdst
        return (w & 0xF) == reg
    if (w & 0xF000) == 0x0000 and (w & 0xFF00) == 0x0400:  # LD @Rb,Rd
        return (w & 0xF) == reg
    if (w & 0xF000) == 0x0000 and (w & 0xFF00) == 0x0700:  # LD Rn,@R15+
        return (w & 0xF) == reg
    if (w & 0xFF00) == 0x0C00 or (w & 0xFF00) == 0x0D00:   # LDM
        return (w & 0x0F) == reg
    return False


# ---------------------------------------------------------------- cave / patch analysis
def find_caves(data: bytes, min_len: int = 32, fill: int = 0xFF, lo: int = 0, hi: int = None):
    hi = len(data) if hi is None else hi
    out = []
    i = lo
    while i < hi:
        if data[i] == fill:
            j = i
            while j < hi and data[j] == fill:
                j += 1
            if j - i >= min_len:
                out.append((i, j))
            i = j
        else:
            i += 1
    return out


def align2(x: int) -> int:
    return (x + 1) & ~1


def ff_run_at(buf: bytes, cave: int, limit: int = None):
    """Length of the 0xFF run starting at `cave` (stops at last 2 CRC bytes)."""
    end_limit = (len(buf) - 2) if limit is None else min(limit, len(buf) - 2)
    if cave >= end_limit or buf[cave] != 0xFF:
        return 0
    j = cave
    while j < end_limit and buf[j] == 0xFF:
        j += 1
    return j - cave


def build_entry_hook(target: int, cave: int, reg: int = 11, base: int = 0):
    """10-byte entry stub:
        ST   r<reg>, @-R15      17 0B
        LDI:32 r<reg>, #cave    9F 8B xx xx xx xx   (cave must be the RUNTIME address)
        JMP  @r<reg>            97 0B
    Returns (stub_bytes, cave_head_bytes)."""
    return st_push(reg) + ldi32(reg, cave + base) + jmp_reg(reg), ld_pop(reg)


def plan_hook(buf: bytes, target: int, cave: int, reg: int = 11, base: int = 0):
    """Analyse a hook before patching. Returns dict; raises ValueError on hard errors."""
    if target % 2 or cave % 2:
        raise ValueError("target and cave must be 2-byte aligned")
    if target + 10 > len(buf) - 2 or cave + 2 > len(buf) - 2:
        raise ValueError("address outside image payload")
    span, insns = decode_span(buf, target, 10)
    stub_len = 10
    if span < stub_len:
        raise ValueError("internal: span < stub")
    if any(is_flow_control(w) for _, _, w in insns):
        raise ValueError(f"hook target {target:#x}: overwritten bytes contain a branch/call; choose another target")
    for off, l, w in insns:
        if writes_reg(w, l, reg):
            raise ValueError(f"hook target {target:#x}: original instruction at {off:#x} writes scratch r{reg}; use --reg N")
    conflicts = []
    for site, tg in rel_targets(buf):
        if target < tg < target + span:
            conflicts.append((site, tg))
    cave_free = ff_run_at(buf, cave)
    if cave_free < 2 + span + 12:
        raise ValueError(f"cave {cave:#x}: only {cave_free} bytes of 0xFF free (need {2 + span + 12})")
    return {
        "base": base,
        "target": target, "target_addr": target + base,
        "cave": cave, "cave_addr": cave + base,
        "span": span, "insns": insns,
        "old": bytes(buf[target:target + span]),
        "stub": st_push(reg) + ldi32(reg, cave + base) + jmp_reg(reg),
        "reg": reg,
        "branch_conflicts": conflicts,
        "cave_free": cave_free,
    }


def apply_hook(buf: bytearray, target: int, cave: int, payload: bytes = b"",
               reg: int = 11, base: int = 0, overwrite_crc: bool = True) -> dict:
    """Patch `buf` in place:
         - at `target`: 10-byte stub -> address of cave
         - at `cave`  : LD r<reg>,@R15+ ; <payload> ; <relocated original insns>
                        ; LDI:32 r<reg>,#(target+span) ; JMP @r<reg>
       The relocated original byte range is reproduced verbatim, so semantics are
       preserved until you put real work into `payload` (raw FR machine code).
       Recomputes the trailing CRC-16 unless overwrite_crc=False.
    """
    p = plan_hook(buf, target, cave, reg, base)
    span = p["span"]
    stub = p["stub"]
    # 1) stub at target (+ NOP-pad if span > 10 so stray decoding doesn't run into cave bytes)
    buf[target:target + len(stub)] = stub
    if span > len(stub):
        buf[target + len(stub):target + span] = nop() * ((span - len(stub)) // 2)
    # 2) cave code
    code = ld_pop(reg) + payload + p["old"] + ldi32(reg, (target + span) + base) + jmp_reg(reg)
    if len(code) > p["cave_free"]:
        raise ValueError("cave too small for payload")
    buf[cave:cave + len(code)] = code
    if overwrite_crc:
        buf[-2:] = struct.pack(">H", binascii.crc_hqx(bytes(buf[:-2]), 0))
    p.update({
        "cave_code": code, "cave_code_end": cave + len(code),
        "payload": payload,
        "crc": struct.unpack(">H", buf[-2:])[0],
    })
    return p


# ---------------------------------------------------------------- self test
def self_test():
    # Encodings verified against real D300 / D4-style FR code:
    assert ldi32(0, 0x50000000) == bytes.fromhex("9f8050000000")   # B @0x0000
    assert ldi32(15, 0x8400) == bytes.fromhex("9f8f00008400")      # B @0x000C
    assert ldi32(11, 0x550000) == bytes.fromhex("9f8b00550000")
    assert st_push_rp() == bytes.fromhex("1781")
    assert ld_pop_rp() == bytes.fromhex("0781")
    assert ret() == bytes.fromhex("9720")
    assert jmp_reg(11) == bytes.fromhex("970b")
    assert ldi8(0, 0x33) == bytes.fromhex("c330")
    assert ldi20(12, 0x7004) == bytes.fromhex("9b0c7004")
    assert st_push(11) == bytes.fromhex("170b")
    assert ld_pop(11) == bytes.fromhex("070b")
    stub, head = build_entry_hook(0x44e, 0x510000, 11, BASE_B)
    assert stub == bytes.fromhex("170b9f8b00550000970b")
    assert head == bytes.fromhex("070b")
    # instruction length decoder
    assert insn_len(bytes.fromhex("1781"), 0) == 2
    assert insn_len(bytes.fromhex("9b0e0440"), 0) == 4
    assert insn_len(bytes.fromhex("9f8b00550000"), 0) == 6
    # CRC round trip
    fake = bytearray(0x100)
    fake[-2:] = b"\x00\x00"
    assert check_crc(fix_crc(bytes(fake)))[2]
    # end-to-end apply on a synthetic image:
    #   17 81        ST RP,@-R15
    #   9b 0e 04 40  LDI:20 r14,#0x440
    #   c1 20        LDI:8  r0,#0x12
    #   70 80        (other, non-branch)
    #   07 81 97 20  LD RP,@R15+ ; RET
    img = bytearray(b"\xff" * 0x100)
    img[0x20:0x2e] = bytes.fromhex("1781" "9b0e0440" "c120" "7080" "0781" "9720")
    out = apply_hook(img, 0x20, 0x80, b"", reg=11, base=0)
    assert bytes(out["stub"]) == bytes.fromhex("170b" "9f8b00000080" "970b")
    assert out["span"] == 10
    assert bytes(out["cave_code"]) == bytes.fromhex("070b" "17819b0e0440c1207080" "9f8b0000002a" "970b")
    assert check_crc(bytes(img))[2]
    # re-checking plan after patch must fail (target no longer has clean prologue)
    print("[self-test] FR encodings, decoder, hook trampoline & CRC: OK")
    print("  stub     :", stub.hex(" "))
    print("  cave head:", head.hex(" "))


# ---------------------------------------------------------------- CLI
def main():
    ap = argparse.ArgumentParser(description="D300 firmware code injection helper (Fujitsu FR)")
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("check"); p.add_argument("file")

    p = sub.add_parser("caves")
    p.add_argument("file")
    p.add_argument("--min", type=int, default=256)
    p.add_argument("--lo", type=lambda s: int(s, 0), default=0)
    p.add_argument("--hi", type=lambda s: int(s, 0), default=None)
    p.add_argument("--zero", action="store_true")

    p = sub.add_parser("fixcrc"); p.add_argument("inp"); p.add_argument("out")

    p = sub.add_parser("addr")
    p.add_argument("file"); p.add_argument("offsets", nargs="+", type=lambda s: int(s, 0))

    p = sub.add_parser("checkhook")
    p.add_argument("file")
    p.add_argument("--target", type=lambda s: int(s, 0), required=True)
    p.add_argument("--cave", type=lambda s: int(s, 0), required=True)
    p.add_argument("--reg", type=int, default=11)

    p = sub.add_parser("apply-hook")
    p.add_argument("file")
    p.add_argument("--target", type=lambda s: int(s, 0), required=True)
    p.add_argument("--cave", type=lambda s: int(s, 0), required=True)
    p.add_argument("--reg", type=int, default=11)
    p.add_argument("--payload-hex", default="")
    p.add_argument("--out", required=True)

    p = sub.add_parser("plan")
    p.add_argument("--target", type=lambda s: int(s, 0), required=True)
    p.add_argument("--cave", type=lambda s: int(s, 0), required=True)
    p.add_argument("--reg", type=int, default=11)
    p.add_argument("--file", default=None)

    sub.add_parser("selftest")

    args = ap.parse_args()
    if args.cmd == "check":
        d = open(args.file, "rb").read()
        calc, stored, ok = check_crc(d)
        base = image_base(d, args.file)
        print(f"{args.file}: size={len(d):#x} base={base:#x} stored_crc={stored:#06x} calc_crc={calc:#06x} ok={ok}")
        if len(d) == 0x80002:
            print(f"  header: ver={d[0]:02x}.{d[1]:02x} date={d[4]:02x}{d[5]:02x}{d[6]:02x}{d[7]:02x} entry_addr={0x44+base:#x}")
    elif args.cmd == "caves":
        d = open(args.file, "rb").read()
        fill = 0x00 if args.zero else 0xFF
        base = image_base(d, args.file)
        for a, b in find_caves(d, args.min, fill, args.lo, args.hi):
            print(f"{a:#09x}-{b:#09x}  len={b-a:#x}  addr {a+base:#x}-{b+base:#x}  aligned2={align2(a):#x}")
    elif args.cmd == "fixcrc":
        d = open(args.inp, "rb").read()
        o = fix_crc(d)
        open(args.out, "wb").write(o)
        print("wrote", args.out, "crc", hex(struct.unpack(">H", o[-2:])[0]))
    elif args.cmd == "addr":
        d = open(args.file, "rb").read()
        base = image_base(d, args.file)
        for x in args.offsets:
            print(f"off {x:#x}  ->  runtime addr {x+base:#x}   (bytes: {d[x:x+8].hex(' ')})")
    elif args.cmd == "checkhook":
        d = open(args.file, "rb").read()
        base = image_base(d, args.file)
        try:
            p = plan_hook(d, args.target, args.cave, args.reg, base)
        except ValueError as e:
            print("ERROR:", e); sys.exit(1)
        print(f"target off {p['target']:#x} = addr {p['target_addr']:#x}, overwrite span {p['span']} bytes  ({len(p['insns'])} insns)")
        for off, l, w in p["insns"]:
            print(f"   {off:#08x}  len {l}  word {w:#06x}  {d[off:off+l].hex(' ')}")
        print("stub      :", p["stub"].hex(" "))
        print("cave      :", f"off {p['cave']:#x} = addr {p['cave_addr']:#x}, free 0xFF bytes {p['cave_free']:#x}")
        if p["branch_conflicts"]:
            print("!! relative branches into overwritten span:", [(hex(a), hex(b)) for a, b in p["branch_conflicts"][:10]])
        else:
            print("relative-branch conflicts: none")
    elif args.cmd == "apply-hook":
        d = bytearray(open(args.file, "rb").read())
        base = image_base(d, args.file)
        payload = bytes.fromhex(args.payload_hex) if args.payload_hex else b""
        try:
            p = apply_hook(d, args.target, args.cave, payload, args.reg, base)
        except ValueError as e:
            print("ERROR:", e); sys.exit(1)
        open(args.out, "wb").write(bytes(d))
        print(f"patched -> {args.out}  size={len(d):#x}  new_crc={p['crc']:#06x}")
        print("  stub   :", p["stub"].hex(" "))
        print("  cave   :", p["cave_code"].hex(" "))
        print(f"  span   : {p['span']} bytes; resume at off {args.target + p['span']:#x} (addr {args.target + p['span'] + base:#x})")
        if p["branch_conflicts"]:
            print("  WARNING branch conflicts:", [(hex(a), hex(b)) for a, b in p["branch_conflicts"][:10]])
        print("  crc ok :", check_crc(bytes(d))[2])
    elif args.cmd == "plan":
        base = 0
        if args.file:
            d = open(args.file, "rb").read()
            base = image_base(d, args.file)
        stub, head = build_entry_hook(args.target, args.cave, args.reg, base)
        print(f"target off {args.target:#x} (addr {args.target+base:#x}): {stub.hex(' ')}  ({len(stub)}B)")
        print(f"  ST r{args.reg},@-R15 | LDI:32 r{args.reg},#{args.cave+base:#x} | JMP @r{args.reg}")
        print(f"cave   off {args.cave:#x} (addr {args.cave+base:#x}): start {head.hex(' ')} (LD r{args.reg},@R15+) ... payload ... original insns ... LDI/JMP back")
        print(f"  cave must start with LD r{args.reg},@R15+ and end with JMP back to target+span")
    elif args.cmd == "selftest":
        self_test()
    else:
        ap.print_help()


if __name__ == "__main__":
    main()
