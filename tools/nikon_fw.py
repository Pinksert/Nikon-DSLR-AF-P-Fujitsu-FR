import struct, sys, os

T1 = bytes.fromhex("""
E8 FE 46 E3 7D AB 5C B9 A5 53 C4 C7 32 CD 9C ED 94 67 4E 5B 48 3A 52 B6 34 F7 8E 12 90 98 82 3C
09 2B 68 A8 24 D5 10 9D 9A D9 A9 7F 50 4B DD 9E 62 1C 6A 64 02 11 DA 4A 6E 35 BD A0 B1 D7 DE 83
5D E5 5E CC DB AC 18 E2 25 69 07 BC 39 97 14 EB B2 73 36 8A 99 B8 1E 2E EF 93 BA EE F5 C5 7B 74
8D E1 C3 4F 41 42 6C E6 A2 06 6F 85 2A 2F 1B 38 08 AF 44 00 33 63 91 22 87 70 B0 43 B5 66 E0 FF
30 AD 8F C1 F4 EA F9 F6 51 D6 D4 3E 04 72 3D 54 78 C0 7E 26 FA 56 58 C9 55 C8 A6 16 23 84 B7 CB
45 7C D8 7A 27 2D CA 03 3F 17 0B 57 BB 3B F0 49 1F D1 86 80 95 20 6B C6 BF AA 79 D2 75 CF AE D0
5F F1 61 F3 FB CE 29 65 0F 31 2C FD 76 0C 4C 4D 60 F8 88 6D A4 EC 9B 92 47 A1 E4 21 FC 81 A7 C2
0E A3 40 0D 8B 59 96 37 E7 F2 77 1D 28 0A 8C 5A 15 9F 01 B3 D3 BE B4 1A 89 E9 13 05 DF DC 71 19
""")
T2 = bytes.fromhex("""
76 0F 43 D9 DB DC 9B 49 4E 42 B7 9F EC 55 19 11 58 23 69 A2 B8 68 E8 2B 91 F3 1A 34 ED 0A 06 89
B2 79 2A C8 EE A3 B5 D0 FD 17 F9 CE 74 39 47 C5 C1 5D 86 7F 6A AB E5 F5 C9 96 71 1C 09 25 D3 8C
0C 02 B1 48 7C 46 3E 08 7B 01 54 6B B9 4F CD F1 51 50 59 A4 A7 6C 3F B6 9D BC 4C 9E 16 37 A1 C0
6E E2 DA 3D 22 CB E7 5B 98 53 92 36 90 AC 31 24 21 C6 63 35 B4 5C 1F 77 4A E4 0D 13 8D C7 99 7E
81 3C 60 28 F0 BF 82 2C 78 7A 5F 93 84 70 EA 9A 8E D2 27 E0 CF 6D 10 9C 56 07 12 FA 26 97 80 E3
E1 61 8A 75 A9 5A DE 1E 5E 4D 66 0E BA 4B 20 40 A8 8F 52 7D DF E6 AF 6F BE FC 94 A0 3A 33 45 14
62 00 87 AE B3 8B D4 CA FF E9 04 88 CC 41 D7 D6 BB 95 32 18 F8 72 65 3B 29 AD 44 1B C2 D8 1D A5
DD 67 D5 30 A6 EF 2F F2 83 2D 03 BD 15 2E D1 73 57 AA FB 85 F4 64 0B C4 F7 EB 38 C3 F6 05 FE B0
""")
T3 = bytes.fromhex("""
00 25 06 bb e3 82 70 ce 86 fb 00 3a f8 bf 76 f5
c3 f6 9d 9e 10 00 fc 9c dd 12 46 93 4f a6 ad 68
94 b8 22 00 00 00 00 00 08 00 00 00 00 00 00 a9
3e 00 00 00 00 aa ba b2 d0 79 a5 00 00 6a 00 d4
83 55 87 9b 5c 27 ab 77 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 cb 71 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 be 37 90 e8 3b 92
35 4b d2 d7 d8 0e 51 8b b0 ec 4c b9 59 2e 66 54
b5 d1 00 1E 0f 5a c4 cd eb 4e 7c 74 8e fa 81 e2
7f 9a a8 5f 32 89 98 07 39 c0 38 1f 01 e0 8d 1d
f3 96 57 a0 0b ed 09 18 8c f4 0d 21 d9 23 78 a1
c1 fe 3c 30 73 5d 40 99 b6 6c 7b 14 ca c2 e6 8a
e9 ae 7a d6 f1 3d a4 34 2b da 63 84 b3 af 88 b7
45 97 dc 20 17 3f 4a 52 03 33 df d3 04 69 91 f0
f9 cc 50 44 ff 80 58 f7 c9 60 6b 53 a7 85 ee 1c
""")
FIX = bytes.fromhex("""
2f 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 ea 00 00 00 00 00 00 00 00 00 00
00 00 00 e1 62 5b cf 67 00 e7 48 0c 7e 7d b1 00
00 1b c5 0a 11 00 00 00 00 00 00 db c6 00 a3 00
00 00 00 00 00 00 00 00 36 42 61 2d b4 4d 1a 9f
64 8f d5 43 05 24 72 02 41 15 6d 6e 47 26 65 13
49 95 00 00 ef 6f 2c bd fd ac 31 de 2a 5e 29 a2
bc 28 c7 56 c8 16 75 e4 19 f2 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 e5 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
""")

def xor_decrypt(buf):
    out = bytearray(buf)
    for i in range(len(out)):
        out[i] ^= T1[i & 255] ^ T2[(i >> 8) & 255] ^ T3[(i >> 16) & 255] ^ FIX[(i >> 16) & 255]
    return bytes(out)

def crc16(buf):
    tab = []
    for i in range(256):
        c = i << 8
        for _ in range(8):
            c = ((c << 1) ^ 0x1021) & 0xffff if (c & 0x8000) else (c << 1) & 0xffff
        tab.append(c)
    crc = 0
    for b in buf:
        crc = ((crc << 8) ^ tab[((crc >> 8) ^ b) & 0xff]) & 0xffff
    return crc

def unpack(path, outdir):
    raw = open(path, 'rb').read()
    dec = xor_decrypt(raw)
    count = struct.unpack('>I', dec[0x20:0x24])[0]
    dirsize = struct.unpack('>I', dec[0x24:0x28])[0]
    os.makedirs(outdir, exist_ok=True)
    open(os.path.join(outdir, 'container_dec.bin'), 'wb').write(dec)
    mods = []
    for i in range(count):
        off = 0x30 + i * 0x20
        name = dec[off:off+16].split(b'\0')[0].decode('ascii')
        moff, msize, flags, reserved = struct.unpack('>IIII', dec[off+16:off+32])
        data = dec[moff:moff+msize]
        open(os.path.join(outdir, name), 'wb').write(data)
        print(f"{name} off={moff:#x} size={msize:#x} flags={flags:#x} crc_ok={crc16(data[:-2]) == struct.unpack('>H', data[-2:])[0]}")
        mods.append((name, moff, msize))
    print('count', count, 'dirsize', hex(dirsize), 'total', hex(len(dec)))
    return mods

if __name__ == '__main__':
    unpack(sys.argv[1], sys.argv[2])
