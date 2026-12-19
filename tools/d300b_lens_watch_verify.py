#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""frbox (D300 B) watchpoint verification for the 0x9F58D105 lens-info writer.

Read-only on the B image: no firmware bytes are modified.  The script runs the
real D300 B code (pure-Python FR emulator frbox) with `bus.watch` on
0x9F58D105 / 0x9F58D106 and traces:

    task 5 table entry (ROM 0x54C7C..0x54C8F) -> 0x12DFAE
      0x12DFD0 call 0x12E1EC  select sync-table entry from 0x1BC020[id]
                              (id 0x26 -> 0x1BC280, stored at 0x9F58D858)
      0x12DFE0 call 0x12E326  flag/status gate & slot counters (0x9F58DA7C/86)
      0x12DFF0 call 0x12E412  reverse copy from 0x9F58D87C to entry->ram_addr
                              (0x12E45A: STB -> 0x9F58D105..0x9F58D123)
      0x12DFFE call 0x12E674  post-copy callback -> 0x12F40A (reads 0x9F58D105)

Run:  python d300b_lens_watch_verify.py [--json OUT]
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_FRBOX = r"D:/Documents/Workbuddy/D300模拟器/D300-emulator-analysis/emu"
BASE_B = 0x40000


def default_b_image():
    cands = [
        os.environ.get('D300_B_IMAGE', ''),
        os.path.join(HERE, '..', 'd300_repo', 'B3000111.bin'),
        os.path.join(HERE, '..', 'firmware', 'D300', 'B3000111.bin'),
        os.path.join(HERE, '..', '..', 'firmware', 'D300', 'B3000111.bin'),
    ]
    for c in cands:
        if c and os.path.isfile(c):
            return os.path.normpath(c)
    raise SystemExit('B3000111.bin not found (tried: %s)' % ', '.join(x for x in cands if x))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--frbox', default=DEFAULT_FRBOX)
    ap.add_argument('--image', default=None)
    ap.add_argument('--json', default=os.path.join(HERE, 'd300b_lens_watch_results.json'))
    args = ap.parse_args()

    sys.path.insert(0, args.frbox)
    from frbox.machine import create
    from fr_emu import TABLE, sx

    image_path = os.path.abspath(args.image) if args.image else default_b_image()
    raw = open(image_path, 'rb').read()

    def new_machine():
        m = create('d300-b')
        m.load(image_path)
        # frbox default svc hook is not used here: return 0 from int #0x40
        def svc(cpu, num, pc):
            cpu.r[12] = 0
        m.cpu.svc_hook = svc
        m.cpu.r[15] = 0x3F000
        return m

    def decode_call_target(va):
        ins = TABLE.decode(raw, va - BASE_B)
        assert ins is not None, hex(va)
        mn, bs, v, size, w = ins
        assert mn in ('call', 'call:d'), (hex(va), mn)
        rel = v['rel12']
        return va + 2 + sx(rel, 11) * 2

    results = {'image': os.path.basename(image_path), 'tests': {}}
    fails = []

    def check(name, cond, detail):
        results['tests'][name] = {'pass': bool(cond), 'detail': detail}
        if not cond:
            fails.append(name)
        print(('PASS' if cond else 'FAIL'), name, '|', detail)

    # --- T1: static table/descriptor/task-entry facts -----------------------
    m = new_machine()
    d26 = [m.bus.rd(0x1BC280 + i, 1) for i in range(16)]
    desc_ok = (int.from_bytes(bytes(d26[0:4]), 'big') == 0x9F58D105
               and int.from_bytes(bytes(d26[4:8]), 'big') == 0x1E
               and int.from_bytes(bytes(d26[8:12]), 'big') == 0
               and int.from_bytes(bytes(d26[12:16]), 'big') == 0x12F40A)
    check('descriptor_0x1BC280_id26', desc_ok,
          'ram_addr=0x%08X len=0x%X flag=%d on_update=0x%08X' % tuple(
              [int.from_bytes(bytes(d26[o:o + 4]), 'big') for o in (0, 4, 8, 12)]))

    t1 = [m.bus.rd(0x1CA934 + i, 1) for i in range(12)]
    t1_ok = (int.from_bytes(bytes(t1[0:4]), 'big') == 0x26
             and int.from_bytes(bytes(t1[4:8]), 'big') == 0x9F58D105
             and int.from_bytes(bytes(t1[8:12]), 'big') == 0x1E)
    check('sync_table_0x1CA934_id26', t1_ok,
          'id=%d (0x%X) ram_addr=0x%08X len=0x%X' % (
              int.from_bytes(bytes(t1[0:4]), 'big'),
              int.from_bytes(bytes(t1[0:4]), 'big'),
              int.from_bytes(bytes(t1[4:8]), 'big'),
              int.from_bytes(bytes(t1[8:12]), 'big')))

    te = [m.bus.rd(0x54C7C + 4 * i, 4) for i in range(6)]
    task_ok = (te[0] == 0x40000000 and te[1] == 0x12DFAE and te[2] == 0x9F8036A4
               and te[3] == 0 and te[4] == 0x68000218 and te[5] == 0x00060005)
    check('task5_entry_0x54C7C', task_ok,
          ' '.join('%08X' % x for x in te))

    sites = {0x12DFD0: 0x12E1EC, 0x12DFE0: 0x12E326,
             0x12DFF0: 0x12E412, 0x12DFFE: 0x12E674}
    got = {hex(k): hex(decode_call_target(k)) for k in sites}
    check('handler_call_sites', all(decode_call_target(k) == v for k, v in sites.items()),
          str(got))

    # --- T2: selector 0x12E1EC -> 0x9F58D858=0x1BC280 ------------------------
    m = new_machine()
    m.bus.wr(0x9F58DA83, 1, 0)
    m.bus.wr(0x9F58DA84, 1, 0x26)
    m.bus.watch.update({0x9F58D858, 0x9F58D105})
    m.bus.access_log.clear()
    r = m.call_function(0x12E1EC, max_steps=50000, ret_pc=0x81338)
    w = [(a, n, v, pc) for k, a, n, v, pc in m.bus.access_log if k == 'W']
    val = m.bus.rd(0x9F58D858, 4)
    check('selector_0x12E1EC', val == 0x1BC280 and any(a == 0x9F58D858 and pc == 0x12E274 for a, n, v, pc in w),
          f'steps={r["steps"]} D858={val:#x} writes=' + str([(hex(a), hex(pc)) for a, n, v, pc in w]))

    # --- T3: direct writer call 0x12E412 watchpoint -------------------------
    m = new_machine()
    payload = bytes((0xA0 + i) & 0xFF for i in range(0x1E))
    m.bus.wr(0x9F58D858, 4, 0x1BC280)
    m.bus.wr(0x9F58DA80, 1, len(payload))
    for i, v in enumerate(payload):
        m.bus.wr(0x9F58D87C + i, 1, v)
    m.bus.watch.update({0x9F58D105, 0x9F58D106})
    m.bus.access_log.clear()
    m.bus.all_writes.clear()
    r = m.call_function(0x12E412, r4=0x9F58DA80, r5=0x9F58D858, r6=0x9F58D87C,
                        max_steps=20000, ret_pc=0x81338)
    watched = [(hex(a), hex(v), hex(pc)) for k, a, n, v, pc in m.bus.access_log
               if k == 'W' and a in (0x9F58D105, 0x9F58D106)]
    wr105 = [(a, v, pc) for a, n, v, pc in m.bus.all_writes
             if 0x9F58D105 <= a <= 0x9F58D123 and n == 1]
    got = bytes(m.bus.rd(0x9F58D105 + i, 1) for i in range(len(payload)))
    order = [a for a, v, pc in wr105]
    check('writer_0x12E412_watch',
          got == payload and all(pc == 0x12E45A for a, v, pc in wr105)
          and order == sorted(order, reverse=True) and len(wr105) == len(payload),
          f'steps={r["steps"]} watched={watched} writes={len(wr105)}'
          + (f' order=0x{order[0]:X}..0x{order[-1]:X}' if order else ' order=none')
          + ' pc=0x12E45A')

    # --- T4: full handler call-site chain 0x12DFF0 -> ... -> 0x12F40A -------
    m = new_machine()
    c = m.cpu
    c.dr[1] = 0x81338
    c.r[8] = 0x62
    c.pc = 0x12DFF0
    m.bus.wr(0x9F58D858, 4, 0x1BC280)
    m.bus.wr(0x9F58DA82, 1, 0x26)
    m.bus.wr(0x9F58DA83, 1, 0)
    m.bus.wr(0x9F58DA84, 1, 0x26)
    for i, v in enumerate(payload):
        m.bus.wr(0x9F58D87C + i, 1, v)
    m.bus.wr(0x9F58DA80, 1, len(payload))
    m.bus.watch.update({0x9F58D105, 0x9F58D106})
    m.bus.access_log.clear()
    pcs = []
    for _ in range(2000):
        pcs.append(c.pc)
        c.step()
        if c.pc == 0x12E000:
            break
    got = bytes(m.bus.rd(0x9F58D105 + i, 1) for i in range(len(payload)))
    watched = [(hex(a), hex(v), hex(pc)) for k, a, n, v, pc in m.bus.access_log
               if a in (0x9F58D105, 0x9F58D106)]
    need = [0x12DFF0, 0x12E412, 0x12E45A, 0x12DFF4, 0x12DFFE,
            0x12E674, 0x12E6F0, 0x12F40A, 0x12F416]
    missing = [hex(x) for x in need if x not in pcs]
    check('handler_chain_0x12DFF0_to_0x12F40A',
          got == payload and not missing and any(a == 0x9F58D105 and pc == 0x12E45A for k, a, n, v, pc in m.bus.access_log if k == 'W')
          and any(a == 0x9F58D105 and pc == 0x12F416 for k, a, n, v, pc in m.bus.access_log if k == 'R'),
          f'steps={len(pcs)} stop_pc=0x{c.pc:X} missing={missing} watched={watched}')

    # --- T5: gate 0x12E326 updates slot bookkeeping (with entry flag 0) -----
    m = new_machine()
    m.bus.wr(0x9F58DA83, 1, 0)
    m.bus.wr(0x9F58DA84, 1, 0x26)
    m.call_function(0x12E1EC, max_steps=50000, ret_pc=0x81338)   # select id 0x26
    m.bus.watch.update({0x9F58DA7C, 0x9F58DA86})
    m.bus.access_log.clear()
    r = m.call_function(0x12E326, max_steps=50000, ret_pc=0x81338)
    w = [(hex(a), hex(v), hex(pc)) for k, a, n, v, pc in m.bus.access_log if k == 'W']
    check('gate_0x12E326_slot_updates',
          m.bus.rd(0x9F58DA7C, 1) == 0x26 and m.bus.rd(0x9F58DA86, 1) == 8,
          f'steps={r["steps"]} DA7C={m.bus.rd(0x9F58DA7C, 1):#x} DA86={m.bus.rd(0x9F58DA86, 1):#x} writes={w}')

    results['fails'] = fails
    open(args.json, 'w', encoding='utf-8').write(json.dumps(results, ensure_ascii=False, indent=2))
    print('\nwrote', args.json, '| fails:', fails)
    return 1 if fails else 0


if __name__ == '__main__':
    sys.exit(main())
