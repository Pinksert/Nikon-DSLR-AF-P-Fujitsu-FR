#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
D600 B(FR) 1.02 / 1.03 代码簇分析 + D300 <-> D600 函数指纹匹配

输入（均在工作区 work/ghidra/ 下）:
  d600_afp_cluster.txt   D600 B 1.03 运行地址 0x170000-0x178000 的 FR 反汇编 (Ghidra, 基址 0x40000)
  d600_102_cluster.txt   D600 B 1.02 同区间的 FR 反汇编
  d300_cluster.txt       D300 B 1.11 同区间的 FR 反汇编
  d300_funcs_insns.tsv   D300 B 全程序 2725 个 Ghidra 函数的助记符序列
  ../d600_B_102_103.bsdiff  D600 B 1.02->1.03 bsdiff 补丁 (用于取真实新增字节块)

思路:
  1) 线性反汇编已逐字节覆盖区间且所有引用目标都落在指令起点上（对齐可靠）。
  2) FR 编译器单出口：以 ret / ret:D(+延迟槽) 切分基本函数块（D600 用 -noanalysis 导入，
     没有 Ghidra Function；ret 切块在 D300 上验证覆盖了 76 个 Ghidra 函数，并额外补出叶子函数）。
  3) 函数指纹 = 归一化助记符序列（去掉延迟槽前缀 "_"、小写、去掉 :D/:8/:20/:32 后缀），
     用 4-gram 集合 Dice 系数比较（短于 4 条时退回序列相似比）。
  4) 用同一指纹做 1.02->1.03 对应函数识别：sim>=0.65 视为旧函数被修改(可含插入块)，
     sim<0.65 且有新增字节视为 1.03 新函数。
"""

import os, re, bz2, statistics
from difflib import SequenceMatcher

HERE = os.path.dirname(os.path.abspath(__file__))

# ---------------------------------------------------------------- 基础工具

def parse_disas(fn):
    """解析 DisasRange.java 的输出: 'ADDR  TEXT   len=N'"""
    ins = []
    with open(fn, 'r', encoding='utf-8', errors='replace') as f:
        for l in f:
            m = re.match(r'^([0-9a-f]{8})  (.*?)\s+len=(\d+)\s*$', l.rstrip('\n'))
            if not m:
                continue
            txt = m.group(2).strip()
            ins.append(dict(addr=int(m.group(1), 16), txt=txt, len=int(m.group(3)),
                            delay=txt.startswith('_'),
                            mn=txt.lstrip('_').split()[0] if txt.strip() else ''))
    return ins


def split_chunks(ins):
    """按 ret / reti(+延迟槽) 切分为函数块。首/尾可能是不完整块（从区间中间切入/切出）。"""
    out = []
    start = ins[0]['addr']
    body = []
    i, n = 0, len(ins)
    while i < n:
        x = ins[i]
        body.append(x)
        base = x['mn'].lower().split(':')[0]
        if base in ('ret', 'reti'):
            j = i + 1
            if j < n and ins[j]['delay']:
                body.append(ins[j])
                j += 1
            out.append(dict(start=start, end=ins[j - 1]['addr'] + ins[j - 1]['len'],
                            body=body, partial=False))
            if j < n:
                start = ins[j]['addr']
                body = []
            i = j
            continue
        i += 1
    if body:
        out.append(dict(start=start, end=ins[-1]['addr'] + ins[-1]['len'],
                        body=body, partial=True))
    return out


def norm_mn(tokens):
    """归一化助记符: 去 '_' 前缀 / 小写 / 去掉 :D 或 :8/:20/:32 后缀"""
    return [t.lstrip('_').lower().split()[0].split(':')[0] for t in tokens]


def grams(seq, k=4):
    return set(zip(*(seq[i:] for i in range(k)))) if len(seq) >= k else set()


def dice(a, b):
    if not a or not b:
        return 0.0
    return 2.0 * len(a & b) / (len(a) + len(b))


def sim4(q, r, gq=None, gr=None):
    """4-gram Dice；短序列(<4)退回序列相似比，避免空集合恒为 0。"""
    if len(q) >= 4 and len(r) >= 4:
        return dice(gq if gq is not None else grams(q), gr if gr is not None else grams(r))
    return SequenceMatcher(None, q, r).ratio()


def ratio(q, r):
    return SequenceMatcher(None, q, r).ratio()


def parse_d300_funcs_tsv(fn):
    """d300_funcs_insns.tsv: addr \\t bytes \\t n_insns \\t mnemonic sequence"""
    out = []
    with open(fn, 'r', encoding='utf-8', errors='replace') as f:
        for l in f:
            p = l.rstrip('\n').split('\t')
            if len(p) < 4:
                continue
            seq = [t.lower().lstrip('_').split(':')[0] for t in p[3].split()]
            out.append(dict(addr=int(p[0], 16), bytes=int(p[1]), n=int(p[2]), seq=seq, name=p[0]))
    return out


def load_bsdiff_inserts(patch_fn, base=0x40000):
    """从 bsdiff4 补丁的 control 块读取纯新增字节区间（extra），换算成运行地址。"""
    def offtin(b):
        y = b[7] & 0x7f
        for i in range(6, -1, -1):
            y = y * 256 + b[i]
        return -y if (b[7] & 0x80) else y
    patch = open(patch_fn, 'rb').read()
    cl = offtin(patch[8:16])
    ctrl = bz2.decompress(patch[32:32 + cl])
    inserts = []
    newpos = oldpos = 0
    for i in range(0, len(ctrl), 24):
        x = offtin(ctrl[i:i + 8])
        y = offtin(ctrl[i + 8:i + 16])
        z = offtin(ctrl[i + 16:i + 24])
        if x:
            newpos += x
            oldpos += x
        if y:
            inserts.append((newpos + base, newpos + y + base))
            newpos += y
        oldpos += z
    return inserts


# ---------------------------------------------------------------- 主流程

def main():
    ins103 = parse_disas(os.path.join(HERE, 'd600_afp_cluster.txt'))
    ins102 = parse_disas(os.path.join(HERE, 'd600_102_cluster.txt'))
    ins300 = parse_disas(os.path.join(HERE, 'd300_cluster.txt'))
    c103 = split_chunks(ins103)
    c102 = split_chunks(ins102)
    c300 = split_chunks(ins300)
    # 区间从 0x170000 切入，首块没有函数序言（前面还有指令），标为不完整块
    c103[0]['partial'] = True
    c102[0]['partial'] = True
    c300[0]['partial'] = True
    print(f"[load] D600 1.03: {len(ins103)} insns / {len(c103)} ret-chunks")
    print(f"[load] D600 1.02: {len(ins102)} insns / {len(c102)} ret-chunks")
    print(f"[load] D300      : {len(ins300)} insns / {len(c300)} ret-chunks")

    q103 = [norm_mn([x['txt'] for x in c['body']]) for c in c103]
    q102 = [norm_mn([x['txt'] for x in c['body']]) for c in c102]
    q300 = [norm_mn([x['txt'] for x in c['body']]) for c in c300]
    g103 = [grams(s) for s in q103]
    g102 = [grams(s) for s in q102]
    g300 = [grams(s) for s in q300]

    inserts = load_bsdiff_inserts(os.path.join(HERE, '..', 'd600_B_102_103.bsdiff'))

    def ins_in(s, e):
        out = []
        for a, b in inserts:
            if b > s and a < e:
                out.append((max(a, s), min(b, e)))
        return out

    # ---------- 1.03 vs 1.02 chunk matching & classification
    recs = []
    for i, c in enumerate(c103):
        s, e = c['start'], c['end']
        best = None
        for j in range(len(c102)):
            d = sim4(q103[i], q102[j], g103[i], g102[j])
            if best is None or d > best[0]:
                best = (d, j)
        d, j = best
        old = c102[j]
        iis = ins_in(s, e)
        ibytes = sum(b - a for a, b in iis)
        if c['partial']:
            status = 'PARTIAL'
        elif d < 0.65 and ibytes > 0:
            status = 'NEW'
        elif ibytes > 0:
            status = 'MOD'
        elif d >= 0.65:
            status = 'SAME'
        else:
            status = 'UNMATCHED'
        recs.append(dict(c=c, i=i, old=old, old_i=j, sim=d, ratio=ratio(q103[i], q102[j]),
                         inserts=iis, ibytes=ibytes, status=status))

    # 每个插入块的指令预览（1.03 反汇编中与插入字节有交叠的指令）
    def ins_preview(a, b, limit=3):
        hits = [x for x in ins103 if x['addr'] < b and x['addr'] + x['len'] > a]
        txt = '; '.join(x['txt'] for x in hits[:limit])
        if len(hits) > limit:
            txt += '; ...'
        return txt

    # ---------- D300 指纹匹配
    d300f = parse_d300_funcs_tsv(os.path.join(HERE, 'd300_funcs_insns.tsv'))
    for f in d300f:
        f['g4'] = grams(f['seq'], 4)
        f['g3'] = grams(f['seq'], 3)
    d300l = []
    for k, c in enumerate(c300):
        d300l.append(dict(addr=c['start'], n=len(c['body']), seq=q300[k],
                          g4=g300[k], g3=grams(q300[k], 3)))

    def best_match(q, gq4, pool, key='g4'):
        gq3 = grams(q, 3)
        best = None
        for t in pool:
            g4 = t['g4']
            d4 = dice(gq4, g4) if gq4 and g4 else SequenceMatcher(None, q, t['seq']).ratio()
            # 取 dice4 最大；同分用 dice3 细化
            if best is None or d4 > best[0] + 1e-12:
                best = (d4, t)
        t = best[1]
        r = ratio(q, t['seq'])
        d3 = dice(gq3, t['g3'])
        return dict(d4=best[0], d3=d3, ratio=r, addr=t['addr'], n=len(t['seq']), seq=t['seq'])

    for r in recs:
        q = q103[r['i']]
        r['m_func'] = best_match(q, g103[r['i']], d300f)
        r['m_loc'] = best_match(q, g103[r['i']], d300l)

    # ---------- 写 TSV 1: 1.03 chunks vs 1.02 / vs D300
    out1 = os.path.join(HERE, 'd600_103_chunks.tsv')
    with open(out1, 'w', encoding='utf-8') as f:
        f.write('status\tnew_start\tnew_end\tnew_bytes\tnew_insns\told_start\told_end\told_insns\tsim4\tseq_ratio\t'
                'ins_bytes\tins_blocks\tins_preview\td300_func\td300_func_n\td300_dice4\td300_dice3\td300_ratio\t'
                'd300_local\td300_local_n\tlocal_dice4\tlocal_ratio\n')
        for r in recs:
            c, old = r['c'], r['old']
            ib = ';'.join(f'{a:#x}-{b:#x}({b-a}B)' for a, b in r['inserts'])
            ip = ' | '.join(f'{a:#x}: {ins_preview(a, b)}' for a, b in r['inserts'])
            mf, ml = r['m_func'], r['m_loc']
            f.write(f"{r['status']}\t{c['start']:#x}\t{c['end']:#x}\t{c['end']-c['start']}\t{len(c['body'])}\t"
                    f"{old['start']:#x}\t{old['end']:#x}\t{len(old['body'])}\t{r['sim']:.3f}\t{r['ratio']:.3f}\t"
                    f"{r['ibytes']}\t{ib}\t{ip}\t{mf['addr']:08x}\t{mf['n']}\t{mf['d4']:.3f}\t{mf['d3']:.3f}\t{mf['ratio']:.3f}\t"
                    f"{ml['addr']:08x}\t{ml['n']}\t{ml['d4']:.3f}\t{ml['ratio']:.3f}\n")
    print('[out]', out1)

    # ---------- 写 TSV 2: 1.02 chunks
    out2 = os.path.join(HERE, 'd600_102_chunks.tsv')
    with open(out2, 'w', encoding='utf-8') as f:
        f.write('start\tend\tbytes\tinsns\tfirst_insn\n')
        for c in c102:
            f.write(f"{c['start']:#x}\t{c['end']:#x}\t{c['end']-c['start']}\t{len(c['body'])}\t{c['body'][0]['txt']}\n")
    print('[out]', out2)

    # ---------- 写 TSV 3: D300 同区间 76 个 Ghidra 函数 -> 最佳 D600 1.03 chunk
    d600best = []
    for i in range(len(c103)):
        d600best.append((c103[i]['start'], len(c103[i]['body']), q103[i], g103[i]))
    out3 = os.path.join(HERE, 'd300_inrange_vs_d600.tsv')
    cnt76 = 0
    with open(out3, 'w', encoding='utf-8') as f:
        f.write('d300_func\td300_bytes\td300_insns\tbest_d600_chunk\td600_insns\tdice4\tdice3\tseq_ratio\n')
        for fn in d300f:
            if not (0x170000 <= fn['addr'] < 0x179000):
                continue
            cnt76 += 1
            q, gq = fn['seq'], fn['g4']
            best = None
            gq3 = grams(q, 3)
            for addr, n, seq, g4 in d600best:
                d4 = dice(gq, g4) if gq and g4 else SequenceMatcher(None, q, seq).ratio()
                if best is None or d4 > best[0]:
                    best = (d4, addr, n, seq)
            d4, addr, n, seq = best
            f.write(f"{fn['name']}\t{fn['bytes']}\t{fn['n']}\t{addr:#x}\t{n}\t{d4:.3f}\t"
                    f"{dice(gq3, grams(seq,3)):.3f}\t{ratio(q,seq):.3f}\n")
    print('[out]', out3, f'({cnt76} D300 funcs in range)')

    # ---------- 控制台摘要
    print('\n=== 1.03 vs 1.02 分类统计 ===')
    from collections import Counter
    print(Counter(r['status'] for r in recs))
    print('\n-- 含新增字节块(insert)的 1.03 函数 --')
    for r in recs:
        if r['inserts']:
            c, old = r['c'], r['old']
            print(f"[{r['status']}] {c['start']:#x}-{c['end']:#x} n={len(c['body'])} "
                  f"(old {old['start']:#x} n={len(old['body'])} sim={r['sim']:.3f}) "
                  f"ins={r['ibytes']}B blocks={len(r['inserts'])}")
            for a, b in r['inserts']:
                print(f"      {a:#x}-{b:#x} ({b-a}B)  {ins_preview(a,b)}")

    print('\n=== D600 1.03 chunks -> D300 匹配统计 ===')
    d4 = sorted(r['m_func']['d4'] for r in recs)
    print('vs D300 2725 funcs : median dice4 = %.3f, max = %.3f, >=0.6: %d, >=0.4: %d'
          % (statistics.median(d4), d4[-1], sum(x >= 0.6 for x in d4), sum(x >= 0.4 for x in d4)))
    ld4 = sorted(r['m_loc']['d4'] for r in recs)
    print('vs D300 243 local : median dice4 = %.3f, max = %.3f, >=0.6: %d, >=0.4: %d'
          % (statistics.median(ld4), ld4[-1], sum(x >= 0.6 for x in ld4), sum(x >= 0.4 for x in ld4)))
    print('\nTop 12 (by dice4 against D300 funcs):')
    for r in sorted(recs, key=lambda r: -r['m_func']['d4'])[:12]:
        m = r['m_func']
        print(f"  D600 {r['c']['start']:#x} n={len(r['c']['body']):3d} [{r['status']:7s}] -> D300 {m['addr']:08x} "
              f"n={m['n']:3d} dice4={m['d4']:.3f} dice3={m['d3']:.3f} ratio={m['ratio']:.3f}")

    print('\n=== 关键变更函数 -> D300 最佳匹配 ===')
    for r in recs:
        if r['status'] in ('NEW', 'MOD'):
            m = r['m_func']
            print(f"  [{r['status']}] {r['c']['start']:#x} n={len(r['c']['body']):3d} -> "
                  f"D300 {m['addr']:08x} n={m['n']:3d} dice4={m['d4']:.3f} dice3={m['d3']:.3f} ratio={m['ratio']:.3f}; "
                  f"local {r['m_loc']['addr']:08x} dice4={r['m_loc']['d4']:.3f}")


if __name__ == '__main__':
    main()
