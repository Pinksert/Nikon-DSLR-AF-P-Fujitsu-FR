import bsdiff4, bz2, struct, sys

def offtin(b):
    y = b[7] & 0x7f
    for i in range(6, -1, -1):
        y = y * 256 + b[i]
    if b[7] & 0x80:
        y = -y
    return y

def parse(patch):
    assert patch[:8] == b'BSDIFF40'
    ctrl_len = offtin(patch[8:16]); diff_len = offtin(patch[16:24]); newsize = offtin(patch[24:32])
    p = 32
    ctrl = bz2.decompress(patch[p:p+ctrl_len]); p += ctrl_len
    diff = bz2.decompress(patch[p:p+diff_len]); p += diff_len
    extra = bz2.decompress(patch[p:])
    ctrls = []
    for i in range(0, len(ctrl), 24):
        x = offtin(ctrl[i:i+8]); y = offtin(ctrl[i+8:i+16]); z = offtin(ctrl[i+16:i+24])
        ctrls.append((x,y,z))
    return ctrls, diff, extra, newsize

def analyze(old, new, name=''):
    patch = bsdiff4.diff(old, new)
    ctrls, diff, extra, newsize = parse(patch)
    print(f"== {name}: old={len(old):#x} new={len(new):#x} ctrls={len(ctrls)} diff={len(diff):#x} extra={len(extra):#x}")
    oldpos = 0; newpos = 0; dp = 0; ep = 0
    segs = []
    for (x,y,z) in ctrls:
        if x:
            # compare diffs
            sub = diff[dp:dp+x]
            nz = [k for k,v in enumerate(sub) if v != 0]
            if nz:
                # ranges of non-zero
                s=nz[0]; last=nz[0]; runs=[]
                for k in nz[1:]:
                    if k != last+1:
                        runs.append((s,last+1)); s=k
                    last=k
                runs.append((s,last+1))
                for (s,e) in runs:
                    segs.append(('mod', newpos+s, newpos+e, oldpos+s, oldpos+e))
            # unchanged copy region - only record big unchanged anchors? skip
            dp += x; oldpos += x; newpos += x
        if y:
            segs.append(('ins', newpos, newpos+y, None, None))
            newpos += y; ep += y
        oldpos += z
    # merge adjacent
    merged=[]
    for s in segs:
        if merged and merged[-1][0]==s[0] and merged[-1][2]==s[1] and (s[0]=='ins' or merged[-1][4]==s[3]):
            m=merged[-1]; merged[-1]=(m[0],m[1],s[2],m[3],s[4])
        else:
            merged.append(s)
    return merged

if __name__ == '__main__':
    old=open(sys.argv[1],'rb').read(); new=open(sys.argv[2],'rb').read()
    segs=analyze(old,new,sys.argv[3] if len(sys.argv)>3 else '')
    for s in segs:
        print(f"{s[0]:4s} new[{s[1]:#08x}:{s[2]:#08x}] len={s[2]-s[1]:#x}  old={hex(s[3]) if s[3] is not None else '-'}")
