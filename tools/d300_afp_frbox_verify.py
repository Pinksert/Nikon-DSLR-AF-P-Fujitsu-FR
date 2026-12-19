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
    AND 0x3F824 (D300 1:1 equivalent of D600 0xFFFF4944) == 4 selects the
    AF-P stubs.  0x3F824 is produced by real firmware commit logic: after the
    0x40 read-back, 0x0A9892 sets 0x45624=0x45669=4 and 0x0A82E2 copies
    0x45624 -> 0x45669 -> 0x3F824 (D600: 0xbfc52590 copies 5565 -> 4944).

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

    def fresh(self, stubs=(), c8_responses=None, c8_fail_first=False):
        r = self.Runner(self.rom, 0x80000, depth_limit=12, stubs=set(stubs))
        orig = r._on_call
        state = {'c8': 0, 'failed': False}

        def hook(cpu, target, pc):
            res = orig(cpu, target, pc)
            if res and target in r.stubs:
                if target in (0x0A8F58, 0x0A8F10):
                    cpu.r[4] = 0
                elif target == 0x0A7F10:
                    cpu.r[4] = 0
                    if (c8_responses is not None
                            and r.m.ram.get(0x4562C, 0) == 0xC8):
                        if c8_fail_first and not state['failed']:
                            state['failed'] = True
                            cpu.r[4] = 1   # transport failure: no scatter/consume
                        else:
                            data = c8_responses[min(state['c8'], len(c8_responses) - 1)]
                            state['c8'] += 1
                            if data is not None:
                                r.m.ram[0x45627] = 0xC8
                                r.m.ram[0x45626] = len(data)
                                for i, v in enumerate(data):
                                    r.m.ram[0x4562C + i] = v
            return res

        r.cpu.call_hook = hook
        return r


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


def arm_afp_commit(r):
    """Real firmware commit after a 0x40 read-back response.

    In the main loop 0x0A9892 sets 0x45624=4 / 0x45669=4 after the 0x40
    scatter; the real commit function 0x0A82E2 then copies
    0x45624 -> 0x45669 -> 0x3F824 (D600: 0xbfc52590 copies 5565 -> 4944).
    Here we emulate the 0x0A9892 state assignment and run the real 0x0A82E2.
    Returns the committed 0x3F824 byte."""
    sb(r, 0x45624, 4)
    r.run(0x0A82E2, max_steps=20000)
    return gb(r, 0x3f824)


def run_ef_scenario(sim, rx40, c2_bytes=None, f1_rx7=0x10, pre=None, arm=True):
    """0x40/C2/F1 real responses, then 0x0A8F10 gate -> 0x0A719A."""
    r = sim.fresh(stubs={0x0A8F58, 0x0A7F10})
    respond(r, 0x40, [rx40, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66])
    state_after_40 = gb(r, 0x3f7f5)
    respond(r, 0xC2, c2_bytes or [0x60, 0x60, 0x01, 0x05])
    respond(r, 0xF1, [0] * 7 + [f1_rx7] + [0] * 18)
    state_f1_bit4 = gb(r, 0x3f7d3)
    state_3f824_pre = gb(r, 0x3f824)
    state_3f824 = arm_afp_commit(r) if arm else state_3f824_pre
    for a, v in (pre or [(0x4561c, 1), (0x3f81c, 2), (0x3f0eb, 4), (0x3f136, 1)]):
        sb(r, a, v)
    r.run(0x0A8F10, max_steps=50000, stop_pcs={0x0A8F3A})
    out = ef_frame(r)
    out.update({
        'gate_byte_3F7F5': state_after_40,
        'state_3F824_pre': state_3f824_pre,
        'state_3F824': state_3f824,
        'F1_bit4_3F7D3': state_f1_bit4,
        'stop_reason': r.ret_reason,
    })
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--frbox', default=DEFAULT_FRBOX)
    ap.add_argument('--src', default=None)
    ap.add_argument('--patched', default=None)
    ap.add_argument('--json', default=os.path.join(HERE, 'd300_afp_frbox_results.json'))
    args = ap.parse_args()

    src_path = os.path.abspath(args.src) if args.src else S.default_src()
    is_temp = False
    if args.patched:
        patched_path = os.path.abspath(args.patched)
    else:
        patched_path = os.path.join(HERE, 'A3000111_afp.bin')
        if not os.path.exists(patched_path):
            import atexit
            import tempfile
            fd, patched_path = tempfile.mkstemp(prefix='A3000111_afp_', suffix='.bin')
            os.close(fd)
            is_temp = True
            atexit.register(lambda p=patched_path: os.path.exists(p) and os.unlink(p))
    info = S.make_image(src_path, patched_path)
    rom = open(patched_path, 'rb').read()
    results = {'image': os.path.basename(patched_path), 'crc16_xmodem': hex(info['crc']),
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
    check('EF_gate_rx0_below3_falls_back_to_E7',
          c['buf'][0] == 0xE7 and c['tx_len'] == 2 and c['rx_len'] == 0
          and c['state_3F824'] == 0x04,
          f"rx0=0x02 (3F824=0x04) -> buf={[hex(x) for x in c['buf']]} tx={c['tx_len']} rx={c['rx_len']}")

    d = run_ef_scenario(sim, 0x03)
    check('EF_gate_boundary_3_selects_EF',
          d['buf'][0] == 0xEF and d['buf'][3] == 0x02 and d['buf'][4] == 0x00
          and d['buf'][5] == 0x18 and d['tx_len'] == 7 and d['rx_len'] == 0
          and d['state_3F824_pre'] == 0x00 and d['state_3F824'] == 0x04,
          f"rx0=0x03, 3F824 {d['state_3F824_pre']:#x}->{d['state_3F824']:#x} -> "
          f"buf={[hex(x) for x in d['buf']]} tx={d['tx_len']} rx={d['rx_len']}")

    e = run_ef_scenario(sim, 0x04, arm=False)
    check('EF_gate_state_3F824_not4_falls_back_to_E7',
          e['buf'][0] == 0xE7 and e['tx_len'] == 2 and e['rx_len'] == 0
          and e['gate_byte_3F7F5'] == 0x04 and e['state_3F824'] == 0x00,
          f"rx0=0x04, 3F824=0x00 -> buf={[hex(x) for x in e['buf']]} tx={e['tx_len']} rx={e['rx_len']}")

    # --- T2: C2/C8 constructor hook ---
    for g1, g2, exp0, exptx, exprx, tag in [
            (0x02, 0x04, 0xC2, 1, 4, 'C2_gate_rx0_below3'),
            (0x04, 0x00, 0xC2, 1, 4, 'C2_gate_state_3F824_not4'),
            (0x03, 0x04, 0xC8, 1, 8, 'C8_gate_true')]:
        r = sim.fresh()
        sb(r, 0x3f7f5, g1)
        sb(r, 0x3f824, g2)
        r.run(0x0A7180, max_steps=20000)
        got = (gb(r, 0x4562c), gb(r, 0x45622), gb(r, 0x45623))
        check(tag, got == (exp0, exptx, exprx),
              f"3F7F5={g1:#04x} 3F824={g2:#04x} -> buf0={got[0]:#04x} tx={got[1]} rx={got[2]}")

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
    for g1, g2, tag, exp_b6 in [
            (0x02, 0x04, 'B6_gate_rx0_below3_no_frame', False),
            (0x03, 0x00, 'B6_gate_state_3F824_not4_no_frame', False),
            (0x03, 0x04, 'B6_gate_true_frame', True)]:
        r = sim.fresh(stubs={0x0A8F10, 0x0A8F58, 0x0A7F10, 0x0A8450})
        sb(r, 0x3f7f5, g1)
        sb(r, 0x3f824, g2)
        sb(r, 0x45667, 0)               # skip the 0x45667 delay branch
        r.cpu.r[4] = 4                  # 0x0A6A30 mode r4==4
        r.run(0x0A6A30, max_steps=20000, stop_pcs={0x0A6B64})
        frm = (gb(r, 0x4562c), gb(r, 0x4562d), gb(r, 0x4562e), gb(r, 0x45622), gb(r, 0x45623))
        stub_calls = [hex(t) for t, pc, a, why in r.stub_log]
        trans = stub_calls.count('0xa7f10')
        if exp_b6:
            ok = (frm == (0xC8, 0, 0, 1, 8) and '0xa8f10' in stub_calls
                  and gb(r, 0x45684) == 0 and gb(r, 0x45685) == 0
                  and gb(r, 0x45686) == 0
                  and trans == 11 and stub_calls.count('0xa8450') == 10)
        else:
            ok = (frm == (0, 0, 0, 0, 0) and '0xa8f10' in stub_calls
                  and trans == 0)
        check(tag, ok,
              f"3F7F5={g1:#04x} 3F824={g2:#04x} buf={[hex(x) for x in frm[:3]]} tx={frm[3]} rx={frm[4]} "
              f"poll_state={gb(r,0x45684)} flags={gb(r,0x45685)} cnt={gb(r,0x45686)} "
              f"transports={trans} stub_calls_n={len(stub_calls)} stop={r.ret_reason}")

    # --- T4b: B6 poll first-response completion & transport-error recovery ---
    rx_ok0 = [0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x27, 0x29]
    for fail_first, tag, exp_trans, exp_cnt in [
            (False, 'B6_poll_first_response_completes', 2, 9),
            (True, 'B6_poll_transport_error_retries', 3, 8)]:
        r = sim.fresh(stubs={0x0A8F10, 0x0A8F58, 0x0A7F10},
                      c8_responses=[rx_ok0], c8_fail_first=fail_first)
        sb(r, 0x3f7f5, 0x03)
        sb(r, 0x3f824, 0x04)
        sb(r, 0x45667, 0)
        r.cpu.r[4] = 4
        r.run(0x0A6A30, max_steps=30000, stop_pcs={0x0A6B64})
        sc = [hex(t) for t, _, _, _ in r.stub_log]
        trans = sc.count('0xa7f10')
        consumed = [gb(r, a) for a in (0x45687, 0x45688, 0x45689, 0x4568a)]
        raw_c8 = [gb(r, a) for a in (0x45680, 0x45681, 0x45682, 0x45683)]
        check(tag,
              trans == exp_trans and gb(r, 0x45684) == 0 and gb(r, 0x45685) == 2
              and gb(r, 0x45686) == exp_cnt and consumed == rx_ok0[4:8]
              and raw_c8 == [0x24, 0x25, 0x00, 0x29],
              f"transports={trans} state={gb(r,0x45684)} flags={gb(r,0x45685)} "
              f"cnt={gb(r,0x45686)} consumed={[hex(x) for x in consumed]} "
              f"rawC8={[hex(x) for x in raw_c8]} stop={r.ret_reason}")

    # --- T5: integrated 0x0A6A30 r4=4 flow: B6 -> C8 polls -> 0x0A8F10 -> EF ---
    rx_nc = [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17]   # rx[6]=0x16: bit0=0
    rx_ok = [0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x27, 0x29]   # rx[6]=0x27: bit0=1
    r = sim.fresh(stubs={0x0A8F58, 0x0A7F10}, c8_responses=[rx_nc, rx_ok])
    respond(r, 0x40, [0x04, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66])
    respond(r, 0xC2, [0x60, 0x60, 0x01, 0x05])
    respond(r, 0xF1, [0] * 7 + [0x10] + [0] * 18)
    committed = arm_afp_commit(r)       # 3F824 = 4 via real 0x0A82E2 commit
    assert committed == 0x04, hex(committed)
    for a, v in [(0x4561c, 1), (0x3f81c, 0x0A), (0x3f0eb, 4), (0x3f136, 1), (0x45667, 0)]:
        sb(r, a, v)
    r.cpu.r[4] = 4
    r.m.all_writes.clear()
    r.cpu.steps = 0
    r.run(0x0A6A30, max_steps=20000, stop_pcs={0x0A6B64})
    buf0_seq = [v for a, n, v, pc in r.m.all_writes if a == 0x4562c and pc != 0]
    out = ef_frame(r)
    consumed = [gb(r, a) for a in (0x45687, 0x45688, 0x45689, 0x4568a)]
    raw_c8 = [gb(r, a) for a in (0x45680, 0x45681, 0x45682, 0x45683)]
    check('integrated_B6_then_EF',
          buf0_seq[:5] == [0xB6, 0xC8, 0xC8, 0xEA, 0xEF]
          and consumed == rx_ok[4:8]
          and raw_c8 == [0x24, 0x25, 0x00, 0x29]
          and gb(r, 0x45684) == 0 and gb(r, 0x45685) == 2 and gb(r, 0x45686) == 8
          and out['buf'] == [0xEF, 0x03, 0x03, 0x02, 0x00, 0x18, 0x00]
          and out['tx_len'] == 7 and out['rx_len'] == 0,
          f"3F824={committed:#x} buf[0] write seq={[hex(x) for x in buf0_seq]} "
          f"consumed={[hex(x) for x in consumed]} rawC8={[hex(x) for x in raw_c8]} "
          f"poll_state={gb(r,0x45684)} flags={gb(r,0x45685)} cnt={gb(r,0x45686)} "
          f"final={[hex(x) for x in out['buf']]} tx={out['tx_len']} rx={out['rx_len']}")

    # --- T6: gate-false regressions vs stock image (non-stack RAM must match) ---
    def _run_e7_state(image, rx40, arm=False):
        rr = sim.Runner(image, 0x80000, depth_limit=12, stubs={0x0A8F58, 0x0A7F10})
        respond(rr, 0x40, [rx40, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66])
        respond(rr, 0xC2, [0x60, 0x60, 0x01, 0x05])
        respond(rr, 0xF1, [0] * 7 + [0x10] + [0] * 18)
        if arm:
            arm_afp_commit(rr)
        for a, v in [(0x4561c, 1), (0x3f81c, 2), (0x3f0eb, 4), (0x3f136, 1)]:
            sb(rr, a, v)
        rr.run(0x0A8F10, max_steps=50000, stop_pcs={0x0A8F3A})
        return rr

    def _nonstack_diff(a, b):
        ks = set(a.m.ram) | set(b.m.ram)
        return sorted(k for k in ks if not (0x7E000 <= k < 0x7F100)
                      and a.m.ram.get(k, 0) != b.m.ram.get(k, 0))

    # --- T5b: full 0x0A6A30 function stack discipline & stock equivalence ---
    def _run_full_6a30(image, gate):
        rr = sim.Runner(image, 0x80000, depth_limit=12,
                        stubs={0x0A8F10, 0x0A8F58, 0x0A7F10, 0x0A8450})
        sb(rr, 0x3f7f5, gate)
        sb(rr, 0x3f824, 0x04)
        sb(rr, 0x45667, 0)
        rr.cpu.r[4] = 4
        rr.run(0x0A6A30, max_steps=30000)
        return rr

    fs_ = _run_full_6a30(rom, 0x02)
    fo_ = _run_full_6a30(orig, 0x02)
    dd_full = _nonstack_diff(fs_, fo_)
    check('full_0A6A30_gate_false_matches_stock',
          fs_.ret_reason == '顶层函数返回' and fs_.cpu.r[15] == 0x7F000
          and not dd_full,
          f'stop={fs_.ret_reason} steps={fs_.cpu.steps} SP=0x{fs_.cpu.r[15]:X} '
          f'non-stack RAM diff={len(dd_full)} {[hex(x) for x in dd_full[:8]]}')

    ft = _run_full_6a30(rom, 0x03)
    check('full_0A6A30_gate_true_timeout_returns_balanced',
          ft.ret_reason == '顶层函数返回' and ft.cpu.r[15] == 0x7F000
          and gb(ft, 0x45684) == 0 and gb(ft, 0x45685) == 0
          and gb(ft, 0x45686) == 0
          and [hex(t) for t, _, _, _ in ft.stub_log].count('0xa7f10') == 11,
          f'stop={ft.ret_reason} steps={ft.cpu.steps} SP=0x{ft.cpu.r[15]:X} '
          f'state={gb(ft,0x45684)} flags={gb(ft,0x45685)} cnt={gb(ft,0x45686)}')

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

    # gate2-false (rx0=0x04 but 3F824=0) must also replay stock E7 path
    pa2 = _run_e7_state(rom, 0x04, arm=False)
    oa2 = _run_e7_state(orig, 0x04, arm=False)
    dd3 = _nonstack_diff(pa2, oa2)
    check('regression_E7_gate2_false_matches_stock', not dd3,
          f'rx0=0x04, 3F824=0x00; non-stack RAM diff addresses={[hex(x) for x in dd3[:8]]} ({len(dd3)})')

    def _run_c2_state2(image, g1, g2):
        rr = sim.Runner(image, 0x80000, depth_limit=12)
        sb(rr, 0x3f7f5, g1)
        sb(rr, 0x3f824, g2)
        rr.run(0x0A7180, max_steps=20000)
        return rr

    pc_ = _run_c2_state(rom, 0x02)
    oc_ = _run_c2_state(orig, 0x02)
    dd2 = _nonstack_diff(pc_, oc_)
    check('regression_C2_fallback_matches_stock', not dd2,
          f'non-stack RAM diff addresses={[hex(x) for x in dd2[:8]]} ({len(dd2)})')

    pc2 = _run_c2_state2(rom, 0x04, 0x00)
    oc2 = _run_c2_state2(orig, 0x04, 0x00)
    dd4 = _nonstack_diff(pc2, oc2)
    check('regression_C2_gate2_false_matches_stock', not dd4,
          f'3F7F5=0x04, 3F824=0x00; non-stack RAM diff addresses={[hex(x) for x in dd4[:8]]} ({len(dd4)})')

    results['fails'] = fails
    open(args.json, 'w', encoding='utf-8').write(json.dumps(results, ensure_ascii=False, indent=2))
    print('\nwrote', args.json, '| fails:', fails)
    if is_temp and os.path.exists(patched_path):
        os.unlink(patched_path)
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())
