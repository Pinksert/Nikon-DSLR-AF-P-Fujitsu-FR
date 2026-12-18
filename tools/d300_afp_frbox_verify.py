#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
frbox verification for the D300 A AF-P stub image (A3000111_afp.bin).

Uses the pure-Python frbox FR emulator (D300-emulator-analysis/emu/fr_run.py)
to drive the real D300 A firmware code paths:

  * "real lens responses" are injected through the firmware's own response
    dispatcher 0x0A8450 (0x45627=echo cmd, 0x45626=count, 0x4562C..=rx bytes),
    which scatters them through the real tables (0x0E66B4 for 0x40, 0x0E66F0
    for 0xC2, 0x0E6720 for 0xF1, ...).
  * 0xF1.rx[7]=0x10 -> 0x3F7D3 bit4 -> 0x0A8F10 gate -> 0x0A719A (E7/EF hook).
  * 0x40.rx[0] -> 0x3F7F5 (the D300 1:1 equivalent of D600 0xFFFF490F) >= 3
    selects the AF-P stubs.

Run:  python d300_afp_frbox_verify.py [--frbox PATH] [--json OUT]
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import d300_afp_stub as S

DEFAULT_FRBOX = r"D:/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/emu"


class Sim:
    def __init__(self, rom, frbox_dir):
        sys.path.insert(0, frbox_dir)
        from fr_run import Runner
        self.Runner = Runner
        self.rom = rom

    def fresh(self, stubs=()):
        return self.Runner(self.rom, 0x80000, depth_limit=12, stubs=set(stubs))


def sb(r, a, v):
    r.m.ram[a] = v & 0xFF


def gb(r, a):
    return r.m.ram.get(a, 0)


def respond(r, cmd, data):
    sb(r, 0x45627, cmd)
    sb(r, 0x45626, len(data))
    for i, v in enumerate(data):
        sb(r, 0x4562c + i, v)
    r.run(0x0A8450, max_steps=50000)


def ef_frame(r):
    return {
        'buf': [gb(r, 0x4562c + i) for i in range(7)],
        'tx_len': gb(r, 0x45622),
        'rx_len': gb(r, 0x45623),
    }


def run_ef_scenario(sim, rx40, c2_bytes=None, f1_rx7=0x10, pre=None):
    """0x40/C2/F1 real responses, then 0x0A8F10 gate -> 0x0A719A."""
    r = sim.fresh(stubs={0x0A8F58, 0x0A7F10})
    respond(r, 0x40, [rx40, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66])
    state_after_40 = gb(r, 0x3f7f5)
    respond(r, 0xC2, c2_bytes or [0x60, 0x60, 0x01, 0x05])
    respond(r, 0xF1, [0] * 7 + [f1_rx7] + [0] * 18)
    state_f1_bit4 = gb(r, 0x3f7d3)
    for a, v in (pre or [(0x4561c, 1), (0x3f81c, 2), (0x3f0eb, 4), (0x3f136, 1)]):
        sb(r, a, v)
    r.run(0x0A8F10, max_steps=50000, stop_pcs={0x0A8F3A})
    out = ef_frame(r)
    out.update({
        'gate_byte_3F7F5': state_after_40,
        'F1_bit4_3F7D3': state_f1_bit4,
        'stop_reason': r.ret_reason,
    })
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--frbox', default=DEFAULT_FRBOX)
    ap.add_argument('--src', default=None)
    ap.add_argument('--patched', default=os.path.join(HERE, 'A3000111_afp.bin'))
    ap.add_argument('--json', default=os.path.join(HERE, 'd300_afp_frbox_results.json'))
    args = ap.parse_args()

    src_path = os.path.abspath(args.src) if args.src else S.default_src()
    info = S.make_image(src_path, os.path.abspath(args.patched))
    rom = open(args.patched, 'rb').read()
    results = {'image': os.path.basename(args.patched), 'crc16_xmodem': hex(info['crc']),
               'stub_bytes': info['length'], 'labels': {k: hex(v) for k, v in info['labels'].items()},
               'tests': {}}
    fails = []

    def check(name, cond, detail):
        results['tests'][name] = {'pass': bool(cond), 'detail': detail}
        if not cond:
            fails.append(name)
        print(('PASS' if cond else 'FAIL'), name, '|', detail)

    sim = Sim(rom, args.frbox)

    # --- T1: EF default strategy through real lens responses ---
    a = run_ef_scenario(sim, 0x04)
    check('EF_default_fields',
          a['buf'][0] == 0xEF and a['buf'][3] == 0x02 and a['buf'][4] == 0x00
          and a['buf'][5] == 0x18 and a['buf'][6] == 0x00
          and a['tx_len'] == 7 and a['rx_len'] == 0,
          f"buf={[hex(x) for x in a['buf']]} tx={a['tx_len']} rx={a['rx_len']} (rx0=0x04)")

    b = run_ef_scenario(sim, 0x04, pre=[(0x4561c, 1), (0x3f81c, 0x0A), (0x3f0eb, 4), (0x3f136, 1)])
    check('EF_buf2_eq_buf1',
          b['buf'][0] == 0xEF and b['buf'][1] == 0x03 and b['buf'][2] == 0x03
          and b['buf'][3] == 0x02 and b['buf'][4] == 0x00 and b['buf'][5] == 0x18 and b['buf'][6] == 0x00
          and b['tx_len'] == 7 and b['rx_len'] == 0,
          f"buf={[hex(x) for x in b['buf']]} tx={b['tx_len']} rx={b['rx_len']} (buf[1] non-zero)")

    c = run_ef_scenario(sim, 0x02)
    check('EF_gate_below3_falls_back_to_E7',
          c['buf'][0] == 0xE7 and c['tx_len'] == 2 and c['rx_len'] == 0,
          f"rx0=0x02 -> buf={[hex(x) for x in c['buf']]} tx={c['tx_len']} rx={c['rx_len']}")

    d = run_ef_scenario(sim, 0x03)
    check('EF_gate_boundary_3_selects_EF',
          d['buf'][0] == 0xEF and d['buf'][3] == 0x02 and d['buf'][4] == 0x00
          and d['buf'][5] == 0x18 and d['tx_len'] == 7 and d['rx_len'] == 0,
          f"rx0=0x03 -> buf={[hex(x) for x in d['buf']]} tx={d['tx_len']} rx={d['rx_len']}")

    # --- T2: C2/C8 constructor hook ---
    for gate, exp0, exptx, exprx, tag in [(0x02, 0xC2, 1, 4, 'C2_gate_below3'),
                                          (0x03, 0xC8, 1, 8, 'C8_gate_true')]:
        r = sim.fresh()
        sb(r, 0x3f7f5, gate)
        r.run(0x0A7180, max_steps=20000)
        got = (gb(r, 0x4562c), gb(r, 0x45622), gb(r, 0x45623))
        check(tag, got == (exp0, exptx, exprx),
              f"gate={gate:#04x} -> buf0={got[0]:#04x} tx={got[1]} rx={got[2]}")

    # --- T3: C8 read-back scatter (real response path) ---
    r = sim.fresh()
    rx = [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17]
    respond(r, 0xC8, rx)
    c8 = {
        '3F812': gb(r, 0x3f812), '3F813': gb(r, 0x3f813), '45621': gb(r, 0x45621),
        '3F814': gb(r, 0x3f814), '45680': gb(r, 0x45680), '45681': gb(r, 0x45681),
        '45682': gb(r, 0x45682), '45683': gb(r, 0x45683),
    }
    exp = {'3F812': 0x10, '3F813': 0x11, '45621': 0x12, '3F814': 0x13,
           '45680': 0x14, '45681': 0x15, '45682': 0x16, '45683': 0x17}
    check('C8_readback_scatter', c8 == exp, f'{ {k: hex(v) for k, v in c8.items()} }')

    # negative control: original image does not scatter 0xC8
    orig = open(src_path, 'rb').read()
    r0 = sim.Runner(orig, 0x80000, depth_limit=12, stubs=set())
    respond(r0, 0xC8, rx)
    check('C8_readback_absent_in_orig',
          gb(r0, 0x3f812) == 0 and gb(r0, 0x45680) == 0,
          f"orig 3F812={gb(r0, 0x3f812):#x} 45680={gb(r0, 0x45680):#x}")

    # --- T4: B6 stub via 0x0A6A30 mode r4=4 ---
    for gate, tag, exp_b6 in [(0x02, 'B6_gate_below3_no_frame', False),
                              (0x03, 'B6_gate_true_frame', True)]:
        r = sim.fresh(stubs={0x0A8F10, 0x0A8F58, 0x0A7F10})
        sb(r, 0x3f7f5, gate)
        sb(r, 0x45667, 0)               # skip the 0x45667 delay branch
        r.cpu.r[4] = 4                  # 0x0A6A30 mode r4==4
        r.run(0x0A6A30, max_steps=20000, stop_pcs={0x0A6B64})
        frm = (gb(r, 0x4562c), gb(r, 0x4562d), gb(r, 0x4562e), gb(r, 0x45622), gb(r, 0x45623))
        stub_calls = [hex(t) for t, pc, a, why in r.stub_log]
        if exp_b6:
            ok = frm == (0xB6, 0, 0, 3, 0) and '0xa8f10' in stub_calls
        else:
            ok = frm == (0, 0, 0, 0, 0) and '0xa8f10' in stub_calls
        check(tag, ok,
              f"gate={gate:#04x} buf={[hex(x) for x in frm[:3]]} tx={frm[3]} rx={frm[4]} "
              f"stub_calls={stub_calls} stop={r.ret_reason}")

    # --- T5: integrated 0x0A6A30 r4=4 flow: B6 -> 0x0A8F10 -> EF ---
    r = sim.fresh(stubs={0x0A8F58, 0x0A7F10})
    respond(r, 0x40, [0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66])
    respond(r, 0xC2, [0x60, 0x60, 0x01, 0x05])
    respond(r, 0xF1, [0] * 7 + [0x10] + [0] * 18)
    for a, v in [(0x4561c, 1), (0x3f81c, 0x0A), (0x3f0eb, 4), (0x3f136, 1), (0x45667, 0)]:
        sb(r, a, v)
    r.cpu.r[4] = 4
    r.m.all_writes.clear()
    r.cpu.steps = 0
    r.run(0x0A6A30, max_steps=20000, stop_pcs={0x0A6B64})
    buf0_seq = [v for a, n, v, pc in r.m.all_writes if a == 0x4562c]
    out = ef_frame(r)
    check('integrated_B6_then_EF',
          buf0_seq[:3] == [0xB6, 0xEA, 0xEF]
          and out['buf'] == [0xEF, 0x03, 0x03, 0x02, 0x00, 0x18, 0x00]
          and out['tx_len'] == 7 and out['rx_len'] == 0,
          f"buf[0] write seq={[hex(x) for x in buf0_seq]} final={[hex(x) for x in out['buf']]} "
          f"tx={out['tx_len']} rx={out['rx_len']}")

    # --- T6: gate-false regressions vs stock image (non-stack RAM must match) ---
    def _run_e7_state(image, rx40):
        rr = sim.Runner(image, 0x80000, depth_limit=12, stubs={0x0A8F58, 0x0A7F10})
        respond(rr, 0x40, [rx40, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66])
        respond(rr, 0xC2, [0x60, 0x60, 0x01, 0x05])
        respond(rr, 0xF1, [0] * 7 + [0x10] + [0] * 18)
        for a, v in [(0x4561c, 1), (0x3f81c, 2), (0x3f0eb, 4), (0x3f136, 1)]:
            sb(rr, a, v)
        rr.run(0x0A8F10, max_steps=50000, stop_pcs={0x0A8F3A})
        return rr

    def _nonstack_diff(a, b):
        ks = set(a.m.ram) | set(b.m.ram)
        return sorted(k for k in ks if not (0x7E000 <= k < 0x7F100)
                      and a.m.ram.get(k, 0) != b.m.ram.get(k, 0))

    pa = _run_e7_state(rom, 0x02)
    oa = _run_e7_state(orig, 0x02)
    dd = _nonstack_diff(pa, oa)
    check('regression_E7_fallback_matches_stock', not dd,
          f'non-stack RAM diff addresses={[hex(x) for x in dd[:8]]} ({len(dd)})',
          )

    def _run_c2_state(image, gate):
        rr = sim.Runner(image, 0x80000, depth_limit=12)
        sb(rr, 0x3f7f5, gate)
        rr.run(0x0A7180, max_steps=20000)
        return rr

    pc_ = _run_c2_state(rom, 0x02)
    oc_ = _run_c2_state(orig, 0x02)
    dd2 = _nonstack_diff(pc_, oc_)
    check('regression_C2_fallback_matches_stock', not dd2,
          f'non-stack RAM diff addresses={[hex(x) for x in dd2[:8]]} ({len(dd2)})')

    results['fails'] = fails
    open(args.json, 'w', encoding='utf-8').write(json.dumps(results, ensure_ascii=False, indent=2))
    print('\nwrote', args.json, '| fails:', fails)
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())
