```python
#!/usr/bin/env python3
"""Generate deterministic seed files for fuzzing libarchive's read side."""
import bz2
import hashlib
import hmac
import lzma
import os
import struct
import sys
import zlib

SEEDS = []


def seed(name):
    def deco(fn):
        SEEDS.append((name, fn))
        return fn
    return deco


def le16(n):
    return struct.pack("<H", n)


def le32(n):
    return struct.pack("<I", n & 0xFFFFFFFF)


def le64(n):
    return struct.pack("<Q", n)


def crc32(b):
    return zlib.crc32(b) & 0xFFFFFFFF


TEXT = (b"The quick brown fox jumps over the lazy dog. "
        b"Pack my box with five dozen liquor jugs. ") * 4
NOISE = bytes((i * i * 31 + i * 7 + (i >> 3)) & 0xFF for i in range(400))
CODE = b"".join(b"\x55\x89\xe5\xe8" + le32(0x100 + i * 16) + b"\x90\xc3"
                for i in range(20))
DICT = 65536
LZ1 = {"id": lzma.FILTER_LZMA1, "dict_size": DICT, "lc": 3, "lp": 0, "pb": 2}
LZ2 = {"id": lzma.FILTER_LZMA2, "dict_size": DICT}
LZPROPS = b"\x5d" + le32(DICT)


def rawlz(data, *filters):
    return lzma.compress(data, format=lzma.FORMAT_RAW, filters=list(filters))


def deflate(data):
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


CRCTAB = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = (_c >> 1) ^ (0xEDB88320 if _c & 1 else 0)
    CRCTAB.append(_c)
CRCREV = {t >> 24: i for i, t in enumerate(CRCTAB)}

# --------------------------------------------------------------------------
# ZIP
# --------------------------------------------------------------------------
ZTIME, ZDATE = 0x6000, 0x5821


def zlocal(name, method, flags, crc, csize, usize, extra=b"", ver=20):
    return (b"PK\3\4" + struct.pack("<5H3I2H", ver, flags, method, ZTIME,
                                    ZDATE, crc, csize, usize, len(name),
                                    len(extra)) + name + extra)


def zcentral(name, method, flags, crc, csize, usize, off, extra=b"",
             attr=0o100644 << 16, comment=b"", ver=20):
    return (b"PK\1\2" + struct.pack("<6H3I5H2I", 0x0314, ver, flags, method,
                                    ZTIME, ZDATE, crc, csize, usize,
                                    len(name), len(extra), len(comment), 0, 0,
                                    attr, off) + name + extra + comment)


def zeocd(n, size, off, comment=b""):
    return (b"PK\5\6" + struct.pack("<4H2IH", 0, 0, n, n, size, off,
                                    len(comment)) + comment)


def zextra(tag, data):
    return le16(tag) + le16(len(data)) + data


def zentry(name, data, method=0, comp=None, flags=0, lextra=b"", cextra=b"",
           dd=False, attr=0o100644 << 16, crc=None, comment=b""):
    comp = data if comp is None else comp
    crc = crc32(data) if crc is None else crc
    if dd:
        flags |= 8
        loc = zlocal(name, method, flags, 0, 0, 0, lextra) + comp
        loc += b"PK\7\x08" + struct.pack("<3I", crc, len(comp), len(data))
    else:
        loc = zlocal(name, method, flags, crc, len(comp), len(data),
                     lextra) + comp

    def cen(off):
        return zcentral(name, method, flags, crc, len(comp), len(data), off,
                        cextra, attr, comment)
    return loc, cen


def zjoin(entries, comment=b""):
    out = cd = b""
    for loc, cen in entries:
        cd += cen(len(out))
        out += loc
    return out + cd + zeocd(len(entries), len(cd), len(out), comment)


def zlzma(data):
    return b"\x09\x14" + le16(5) + LZPROPS + rawlz(data, LZ1)


def zipcrypto(data, password, check):
    k = [0x12345678, 0x23456789, 0x34567890]

    def upd(c):
        k[0] = (k[0] >> 8) ^ CRCTAB[(k[0] ^ c) & 0xFF]
        k[1] = ((k[1] + (k[0] & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        k[2] = (k[2] >> 8) ^ CRCTAB[(k[2] ^ (k[1] >> 24)) & 0xFF]
    for c in password:
        upd(c)
    out = bytearray()
    for c in bytes(range(11)) + bytes([check]) + data:
        t = (k[2] | 2) & 0xFFFF
        out.append(c ^ (((t * (t ^ 1)) >> 8) & 0xFF))
        upd(c)
    return bytes(out)


def make_sbox():
    box = [0] * 256
    p = q = 1
    while True:
        p = (p ^ (p << 1) ^ (0x1B if p & 0x80 else 0)) & 0xFF
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 9
        x = q
        for r in range(1, 5):
            x ^= ((q << r) | (q >> (8 - r))) & 0xFF
        box[p] = x ^ 0x63
        if p == 1:
            break
    box[0] = 0x63
    return box


SBOX = make_sbox()


def xtime(a):
    return ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 0xFF


def aes_schedule(key):
    nk = len(key) // 4
    rounds = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (rounds + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = xtime(rcon)
        elif nk > 6 and i % nk == 4:
            t = [SBOX[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(rounds + 1)]


def aes_block(sched, block):
    s = [a ^ b for a, b in zip(block, sched[0])]
    last = len(sched) - 1
    for r in range(1, last + 1):
        s = [SBOX[s[(i + 4 * (i % 4)) % 16]] for i in range(16)]
        if r != last:
            m = []
            for c in range(0, 16, 4):
                a = s[c:c + 4]
                allx = a[0] ^ a[1] ^ a[2] ^ a[3]
                m += [a[i] ^ allx ^ xtime(a[i] ^ a[(i + 1) % 4])
                      for i in range(4)]
            s = m
        s = [a ^ b for a, b in zip(s, sched[r])]
    return bytes(s)


def winzip_aes(data, password, strength):
    klen = 8 + 8 * strength
    salt = bytes(range(1, klen // 2 + 1))
    dk = hashlib.pbkdf2_hmac("sha1", password, salt, 1000, 2 * klen + 2)
    sched = aes_schedule(dk[:klen])
    out = bytearray()
    for i in range(0, len(data), 16):
        ks = aes_block(sched, (i // 16 + 1).to_bytes(16, "little"))
        out += bytes(a ^ b for a, b in zip(data[i:i + 16], ks))
    mac = hmac.new(dk[klen:2 * klen], bytes(out), "sha1").digest()[:10]
    return salt + dk[2 * klen:] + bytes(out) + mac


def aes_extra(strength, method, vendor=b"AE", version=2):
    return zextra(0x9901, le16(version) + vendor + bytes([strength])
                  + le16(method))


@seed("zip.valid__deflate-descriptor-unix-extras")
def _():
    ut = zextra(0x5455, b"\7" + le32(1700000000) * 3)
    cut = zextra(0x5455, b"\7" + le32(1700000000))
    ux = zextra(0x7875, b"\1\4" + le32(1000) + b"\4" + le32(1000))
    up = zextra(0x7075, b"\1" + le32(crc32(b"cafe.txt"))
                + "caf\u00e9.txt".encode())
    old = zextra(0x5855, le32(1700000000) * 2 + le16(1000) * 2)
    ux2 = zextra(0x7855, le16(1000) * 2)
    xl = zextra(0x6C78, b"\x0f" + le16(0x0314) + le16(1)
                + le32(0o100755 << 16) + le16(2) + b"hi")
    return zjoin([
        zentry(b"dir/", b"", attr=(0o40755 << 16) | 0x10, lextra=ut + ux,
               cextra=cut),
        zentry(b"dir/a.txt", TEXT, 8, deflate(TEXT), dd=True,
               lextra=ut + ux, cextra=cut),
        zentry(b"cafe.txt", b"stored", lextra=up + old, cextra=up),
        zentry(b"xl.bin", b"streamed attributes", lextra=xl + ux2),
        zentry(b"link", b"dir/a.txt", attr=0o120777 << 16, comment=b"note"),
    ], b"archive comment")


@seed("zip.valid__zip64-records")
def _():
    m = 0xFFFFFFFF
    comp = deflate(TEXT)
    n1, n2 = b"big.txt", b"stream.txt"
    crc = crc32(TEXT)
    out = zlocal(n1, 8, 0, crc, m, m, zextra(
        1, le64(len(TEXT)) + le64(len(comp))), 45) + comp
    off2 = len(out)
    out += zlocal(n2, 8, 8, 0, m, m, zextra(1, le64(0) * 2), 45) + comp
    out += b"PK\7\x08" + le32(crc) + le64(len(comp)) + le64(len(TEXT))
    cdoff = len(out)
    cd = b""
    for n, fl, off in ((n1, 0, 0), (n2, 8, off2)):
        cd += zcentral(n, 8, fl, crc, m, m, m, zextra(
            1, le64(len(TEXT)) + le64(len(comp)) + le64(off)), ver=45)
    out += cd
    z64 = len(out)
    out += b"PK\6\6" + le64(44) + struct.pack(
        "<2H2I4Q", 0x032D, 45, 0, 0, 2, 2, len(cd), cdoff)
    out += b"PK\6\7" + le32(0) + le64(z64) + le32(1)
    return out + b"PK\5\6" + struct.pack("<4H2IH", 0, 0, 0xFFFF, 0xFFFF,
                                         m, m, 0)


@seed("zip.valid__zipcrypto-and-winzip-aes")
def _():
    pw = b"secret"
    comp = deflate(TEXT)
    crc = crc32(TEXT)
    e1, e3 = aes_extra(1, 0), aes_extra(3, 8)
    return zjoin([
        zentry(b"trad.txt", TEXT, 8, zipcrypto(comp, pw, crc >> 24), 1),
        zentry(b"aes128.txt", TEXT, 99, winzip_aes(TEXT, pw, 1), 1, e1, e1,
               crc=0),
        zentry(b"aes256.txt", TEXT, 99, winzip_aes(comp, pw, 3), 1, e3, e3,
               crc=0),
    ])


@seed("zip.valid__bzip2-lzma-xz-methods")
def _():
    return zjoin([
        zentry(b"b.bz2", TEXT, 12, bz2.compress(TEXT)),
        zentry(b"l.lzma", TEXT, 14, zlzma(TEXT), 2),
        zentry(b"x.xz", TEXT, 95, lzma.compress(
            TEXT, check=lzma.CHECK_CRC32, filters=[LZ2])),
    ])


@seed("zip.boundary__ppmd8-order-memory-limits")
def _():
    zeros = bytes(200)
    zstd = (b"\x28\xb5\x2f\xfd\x20\x28" + (0 | 0 << 1 | 8 << 3).to_bytes(
        3, "little") + b"zstd-raw" + (1 | 1 << 1 | 32 << 3).to_bytes(
        3, "little") + b"R")
    return zjoin([
        # order 2, 1 MiB: an all-zero range coder stream decodes to zeros
        zentry(b"min.ppmd", zeros, 98, le16(0x0001) + bytes(96)),
        # order 16, 1 MiB, cut-off restoration
        zentry(b"max.ppmd", NOISE[:150], 98, le16(0x100F) + NOISE[:200]),
        zentry(b"rle.zst", b"zstd-raw" + b"R" * 32, 93, zstd),
    ])


@seed("zip.boundary__empty-name-and-zero-length-fields")
def _():
    empties = b"".join(zextra(t, b"") for t in (0xCAFE, 0x7875, 0x5455))
    return zjoin([
        zentry(b"", b""),
        zentry(b"zero-deflate", b"", 8, deflate(b"")),
        zentry(b"one", b"1", lextra=zextra(0xCAFE, b"")),
        zentry(b"extras", b"x", lextra=empties),
        zentry(b"n" * 255, b"", dd=True),
    ])


@seed("zip.semantic__local-central-mismatch")
def _():
    comp = deflate(TEXT)

    def cen(off):
        return zcentral(b"other-name.txt", 0, 1, 0x12345678, len(comp) + 5,
                        7, off, attr=0o40755 << 16)
    return zjoin([
        (zlocal(b"name.txt", 8, 0, crc32(TEXT), len(comp), len(TEXT))
         + comp, cen),
        zentry(b"badcrc.txt", TEXT, 8, comp, crc=0xDEADBEEF),
        zentry(b"short.txt", TEXT[:50], 8, comp),
    ])


@seed("zip.malformed__illegal-aes-and-extra-lengths")
def _():
    bad = aes_extra(9, 77, b"XX", 7)
    return zjoin([
        zentry(b"ok.txt", b"fine"),
        zentry(b"aes.txt", b"0123456789" * 4, 99, flags=1, lextra=bad,
               cextra=bad),
        zentry(b"extra.txt", b"data",
               lextra=le16(0x5455) + le16(500) + b"\7abc"),
        zentry(b"lzma.bin", TEXT, 14, b"\x09\x14\x09\x00" + NOISE[:40]),
    ])


@seed("zip.truncated__streamed-third-entry")
def _():
    comp = deflate(NOISE + TEXT)
    a = zentry(b"first.txt", TEXT, 8, deflate(TEXT), dd=True)[0]
    b = zentry(b"second.txt", b"stored data")[0]
    c = zentry(b"third.bin", NOISE + TEXT, 8, comp)[0]
    return a + b + c[:-len(comp) // 2]


@seed("zip.oversized__zip64-exabyte-entry")
def _():
    m = 0xFFFFFFFF
    n = b"huge.bin"
    ex = zextra(1, le64(1 << 60) + le64(1 << 60))
    loc = zlocal(n, 0, 0, 0, m, m, ex, 45) + b"tiny"
    cd = zcentral(n, 0, 0, 0, m, m, 0, ex, ver=45)
    return loc + cd + zeocd(0xFFFE, len(cd), len(loc))


# --------------------------------------------------------------------------
# 7-Zip
# --------------------------------------------------------------------------
def num7(n):
    for i in range(8):
        if n < 1 << (7 * (i + 1)):
            first = ((0xFF00 >> i) & 0xFF) | (n >> (8 * i))
            low = n & ((1 << (8 * i)) - 1)
            return bytes([first]) + low.to_bytes(i, "little")
    return b"\xff" + le64(n)


def coder7(cid, props=b"", nin=1, nout=1):
    cplx = (nin, nout) != (1, 1)
    out = bytes([len(cid) | (0x10 if cplx else 0) | (0x20 if props else 0)])
    out += cid
    if cplx:
        out += num7(nin) + num7(nout)
    if props:
        out += num7(len(props)) + props
    return out


def folder7(coders, binds=(), packed=()):
    out = num7(len(coders)) + b"".join(coders)
    for i, o in binds:
        out += num7(i) + num7(o)
    return out + b"".join(num7(p) for p in packed)


def streams7(pos, packs, folders, counts=None, sizes=(), crcs=(), fcrcs=()):
    """folders: list of (folder bytes, [unpack sizes])"""
    o = b"\x06" + num7(pos) + num7(len(packs)) + b"\x09"
    o += b"".join(num7(p) for p in packs) + b"\0"
    o += b"\x07\x0b" + num7(len(folders)) + b"\0"
    o += b"".join(f for f, _s in folders) + b"\x0c"
    o += b"".join(num7(s) for _f, ss in folders for s in ss)
    if fcrcs:
        o += b"\x0a\x01" + b"".join(le32(c) for c in fcrcs)
    o += b"\0"
    if counts or crcs:
        o += b"\x08"
        if counts:
            o += b"\x0d" + b"".join(num7(c) for c in counts)
        if sizes:
            o += b"\x09" + b"".join(num7(s) for s in sizes)
        if crcs:
            o += b"\x0a\x01" + b"".join(le32(c) for c in crcs)
        o += b"\0"
    return o + b"\0"


def bits7(flags):
    out = bytearray((len(flags) + 7) // 8)
    for i, f in enumerate(flags):
        if f:
            out[i // 8] |= 0x80 >> (i % 8)
    return bytes(out)


def files7(files, count=None, times=True):
    """files: list of (name, mode, kind), kind in s(tream) d(ir) e(mpty)"""
    def prop(t, d):
        return bytes([t]) + num7(len(d)) + d
    n = len(files)
    o = b"\x05" + num7(n if count is None else count)
    kinds = [k for _n, _m, k in files]
    if any(k != "s" for k in kinds):
        o += prop(0x0E, bits7([k != "s" for k in kinds]))
        o += prop(0x0F, bits7([k == "e" for k in kinds if k != "s"]))
    o += prop(0x11, b"\0" + b"".join(
        f[0].encode("utf-16-le") + b"\0\0" for f in files))
    if times:
        o += prop(0x19, bytes(3))
        ft = 133444736000000000
        for t in (0x12, 0x13, 0x14):
            o += prop(t, b"\1\0" + b"".join(
                le64(ft + i * 10000000) for i in range(n)))
    o += prop(0x15, b"\1\0" + b"".join(
        le32(0x8000 | (m << 16) | (0x10 if k == "d" else 0x20))
        for _n, m, k in files))
    return o + b"\0"


def finish7(data, header):
    start = le64(len(data)) + le64(len(header)) + le32(crc32(header))
    return (b"7z\xbc\xaf\x27\x1c\0\4" + le32(crc32(start)) + start + data
            + header)


def header7(streams, files):
    return b"\x01\x04" + streams + files + b"\0"


C_COPY, C_LZMA, C_LZMA2 = b"\0", b"\3\1\1", b"\x21"
C_DEFLATE, C_BZ2, C_PPMD = b"\4\1\x08", b"\4\2\2", b"\3\4\1"
C_X86, C_BCJ2, C_DELTA = b"\3\3\1\3", b"\3\3\1\x1b", b"\3"
F_LZMA = folder7([coder7(C_LZMA, LZPROPS)])


@seed("7zip.valid__solid-lzma2-empty-files-dirs")
def _():
    parts = [TEXT, b"second file\n", b"a.txt"]
    blob = b"".join(parts)
    pk = rawlz(blob, LZ2)
    st = streams7(0, [len(pk)], [(folder7([coder7(C_LZMA2, b"\x08")]),
                                  [len(blob)])], [3],
                  [len(p) for p in parts[:-1]], [crc32(p) for p in parts])
    fs = files7([("dir", 0o40755, "d"), ("dir/a.txt", 0o100644, "s"),
                 ("empty", 0o100600, "e"), ("b\u00e9.txt", 0o100644, "s"),
                 ("link", 0o120777, "s")])
    return finish7(pk, header7(st, fs))


@seed("7zip.valid__encoded-header-bcj-x86-lzma")
def _():
    pk = rawlz(CODE, {"id": lzma.FILTER_X86}, LZ1)
    fo = folder7([coder7(C_LZMA, LZPROPS), coder7(C_X86)], [(1, 0)])
    hd = header7(streams7(0, [len(pk)], [(fo, [len(CODE)] * 2)],
                          crcs=[crc32(CODE)]),
                 files7([("prog.exe", 0o100755, "s")]))
    hp = rawlz(hd, LZ1)
    enc = b"\x17" + streams7(len(pk), [len(hp)], [(F_LZMA, [len(hd)])],
                             fcrcs=[crc32(hd)])
    return finish7(pk + hp, enc)


@seed("7zip.valid__copy-deflate-bzip2-folders")
def _():
    pk = [TEXT, deflate(TEXT), bz2.compress(TEXT)]
    fo = [(folder7([coder7(c)]), [len(TEXT)])
          for c in (C_COPY, C_DEFLATE, C_BZ2)]
    st = streams7(0, [len(p) for p in pk], fo, crcs=[crc32(TEXT)] * 3)
    fs = files7([(n, 0o100644, "s") for n in ("copy", "deflate", "bzip2")])
    return finish7(b"".join(pk), header7(st, fs))


@seed("7zip.valid__ppmd7-and-delta-lzma2")
def _():
    zeros = bytes(300)
    wave = bytes((i * 3 + (i % 4) * 40) & 0xFF for i in range(256))
    dl = rawlz(wave, {"id": lzma.FILTER_DELTA, "dist": 4}, LZ2)
    pk = [bytes(96), dl]
    fo = [(folder7([coder7(C_PPMD, b"\x06" + le32(1 << 20))]), [300]),
          (folder7([coder7(C_LZMA2, b"\x08"), coder7(C_DELTA, b"\x03")],
                   [(1, 0)]), [256, 256])]
    st = streams7(0, [len(p) for p in pk], fo,
                  crcs=[crc32(zeros), crc32(wave)])
    return finish7(b"".join(pk), header7(st, files7(
        [("zeros.bin", 0o100644, "s"), ("wave.raw", 0o100644, "s")])))


@seed("7zip.boundary__bcj2-four-pack-streams")
def _():
    main = rawlz(CODE, LZ1)
    pk = [main, bytes(4), bytes(4), bytes(40)]
    fo = folder7([coder7(C_LZMA, LZPROPS), coder7(C_BCJ2, b"", 4, 1)],
                 [(1, 0)], [0, 2, 3, 4])
    st = streams7(0, [len(p) for p in pk], [(fo, [len(CODE)] * 2)],
                  crcs=[crc32(CODE)])
    return finish7(b"".join(pk), header7(st, files7(
        [("bcj2.exe", 0o100755, "s")])))


@seed("7zip.boundary__ppmd7-max-order-min-memory")
def _():
    pk = b"\0" + NOISE
    fo = folder7([coder7(C_PPMD, b"\x40" + le32(1 << 11))])
    st = streams7(0, [len(pk)], [(fo, [380])], crcs=[0])
    return finish7(pk, header7(st, files7([("p", 0o100644, "s")])))


@seed("7zip.semantic__substream-sizes-and-crc-wrong")
def _():
    pk = rawlz(TEXT, LZ1)
    st = streams7(0, [len(pk)], [(F_LZMA, [len(TEXT)])], [3],
                  [10, len(TEXT) - 12], [1, 2, 3])
    fs = files7([("dir-with-data", 0o40755, "s"), ("link", 0o120777, "s"),
                 ("f", 0o100644, "s"), ("empty-as-dir", 0o40755, "e")])
    return finish7(pk, header7(st, fs))


@seed("7zip.malformed__self-referencing-bind-pair")
def _():
    pk = rawlz(CODE, LZ1)
    fo = folder7([coder7(C_LZMA, LZPROPS), coder7(C_X86)], [(0, 0)])
    st = streams7(0, [len(pk)], [(fo, [len(CODE)] * 2)],
                  crcs=[crc32(CODE)])
    return finish7(pk, header7(st, files7([("loop", 0o100644, "s")])))


@seed("7zip.truncated__inside-next-header")
def _():
    pk = rawlz(TEXT, LZ1)
    hd = header7(streams7(0, [len(pk)], [(F_LZMA, [len(TEXT)])],
                          crcs=[crc32(TEXT)]),
                 files7([("cut.txt", 0o100644, "s")]))
    return finish7(pk, hd)[:-len(hd) // 2]


@seed("7zip.oversized__terabyte-unpack-size")
def _():
    pk = rawlz(TEXT, LZ1)
    fo = folder7([coder7(C_LZMA, b"\x5d" + le32(1 << 26))])
    st = streams7(0, [len(pk)], [(fo, [1 << 40])], crcs=[crc32(TEXT)])
    return finish7(pk, header7(st, files7([("huge", 0o100644, "s")])))


# --------------------------------------------------------------------------
# Shared LZ + Huffman encoder for RAR 3 and RAR 5
# --------------------------------------------------------------------------
class Bits:
    def __init__(self):
        self.parts = []
        self.n = 0

    def put(self, value, n):
        if n:
            self.parts.append(format(value & ((1 << n) - 1), "0%db" % n))
            self.n += n

    def tobytes(self):
        s = "".join(self.parts)
        s += "0" * (-len(s) % 8)
        return bytes(int(s[i:i + 8], 2) for i in range(0, len(s), 8))


def uniform(symbols):
    syms = sorted(set(symbols)) or [0]
    length = max(1, (len(syms) - 1).bit_length())
    return {s: (i, length) for i, s in enumerate(syms)}


def put_tables(bits, tables, sizes):
    lens = []
    for tab, size in zip(tables, sizes):
        lens += [tab[s][1] if s in tab else 0 for s in range(size)]
    ops = []
    i = 0
    while i < len(lens):
        run = 1
        while i + run < len(lens) and lens[i + run] == lens[i]:
            run += 1
        if lens[i] == 0 and run >= 11:
            run = min(run, 138)
            ops.append((19, run - 11, 7))
        elif lens[i] == 0 and run >= 3:
            ops.append((18, run - 3, 3))
        elif i and lens[i] == lens[i - 1] and run >= 3:
            run = min(run, 10)
            ops.append((16, run - 3, 3))
        else:
            run = 1
            ops.append((lens[i], 0, 0))
        i += run
    pre = uniform(o[0] for o in ops)
    for s in range(20):
        bits.put(pre[s][1] if s in pre else 0, 4)
    for s, v, n in ops:
        bits.put(*pre[s])
        bits.put(v, n)


LB3 = [0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56,
       64, 80, 96, 112, 128, 160, 192, 224]
LX3 = [0] * 8 + [1] * 4 + [2] * 4 + [3] * 4 + [4] * 4 + [5] * 4
SB3 = [0, 4, 8, 16, 32, 64, 128, 192]
SX3 = [2, 2, 3, 4, 5, 6, 6, 6]


def len_slot(n, v5):
    """return slot, extra value, extra bits"""
    if not v5:
        s = max(i for i, b in enumerate(LB3) if b <= n)
        return s, n - LB3[s], LX3[s]
    if n < 8:
        return n, 0, 0
    lb = n.bit_length() - 3
    return (lb + 1) * 4 + ((n >> lb) & 3), n & ((1 << lb) - 1), lb


def lz_items(tokens, v5):
    """Items are (table, symbol) or ('raw', value, bits)."""
    out = []
    for t in tokens:
        op = t[0]
        if op == "lit":
            out += [(0, b) for b in t[1]]
        elif op == "match":
            dist, n = t[1], t[2]
            if v5:
                n -= 2 + (dist > 0x100) + (dist > 0x2000) + (dist > 0x40000)
            else:
                n -= 3 + (dist >= 0x2000) + (dist >= 0x40000)
            s, x, nb = len_slot(n, v5)
            out += [(0, s + (262 if v5 else 271)), ("raw", x, nb)]
            d = dist - 1
            if d < 4:
                out.append((1, d))
            else:
                db = d.bit_length() - 2
                out.append((1, (db + 1) * 2 + ((d >> db) & 1)))
                x = d & ((1 << db) - 1)
                if db >= 4:
                    out += [("raw", x >> 4, db - 4), (2, x & 15)]
                else:
                    out.append(("raw", x, db))
        elif op == "rep":
            s, x, nb = len_slot(t[2] - 2, v5)
            out += [(0, t[1] + (258 if v5 else 259)), (3, s), ("raw", x, nb)]
        elif op == "last":
            out.append((0, 257 if v5 else 258))
        elif op == "short":   # RAR 3 only: length 2
            d = t[1] - 1
            s = max(i for i, b in enumerate(SB3) if b <= d)
            out += [(0, 263 + s), ("raw", d - SB3[s], SX3[s])]
        elif op == "filter":  # list of (value, bits)
            out.append((0, 256 if v5 else 257))
            out += [("raw", v, n) for v, n in t[1]]
    return out


def expand(tokens, prior=b""):
    out = bytearray(prior)
    hist = [1, 1, 1, 1]
    last = 0
    for t in tokens:
        if t[0] == "lit":
            out += t[1]
            continue
        if t[0] == "filter":
            continue
        if t[0] == "match":
            dist, last = t[1], t[2]
            hist = [dist] + hist[:3]
        elif t[0] == "short":
            dist, last = t[1], 2
            hist = [dist] + hist[:3]
        elif t[0] == "rep":
            dist, last = hist.pop(t[1]), t[2]
            hist.insert(0, dist)
        else:
            dist = hist[0]
        for _ in range(last):
            out.append(out[-dist])
    return bytes(out[len(prior):])


def lz_tables(items):
    return [uniform(i[1] for i in items if i[0] == t) for t in range(4)]


def put_items(bits, items, tables):
    for i in items:
        if i[0] == "raw":
            bits.put(i[1], i[2])
        else:
            bits.put(*tables[i[0]][i[1]])


def pack3(blocks):
    out = b""
    for n, tokens in enumerate(blocks):
        items = lz_items(tokens, False) + [(0, 256)]
        tabs = lz_tables(items)
        b = Bits()
        b.put(0, 2)  # LZ block, do not keep the old table
        put_tables(b, tabs, [299, 60, 17, 28])
        put_items(b, items, tabs)
        if n + 1 < len(blocks):
            b.put(1, 1)
        else:
            b.put(1, 2)
        out += b.tobytes()
    return out


def pack5(blocks):
    all_items = [lz_items(t, True) for t in blocks]
    tabs = lz_tables(sum(all_items, []))
    out = b""
    for n, items in enumerate(all_items):
        b = Bits()
        if n == 0:
            put_tables(b, tabs, [306, 64, 16, 44])
        put_items(b, items, tabs)
        body = b.tobytes()
        nb = 1 if len(body) < 256 else 2
        size = len(body).to_bytes(nb, "little")
        fl = ((b.n - 1) % 8) | ((nb - 1) << 3)
        fl |= (0x40 if n + 1 == len(blocks) else 0) | (0 if n else 0x80)
        ck = 0x5A ^ fl
        for c in size:
            ck ^= c
        out += bytes([fl, ck]) + size + body
    return out


def undelta(src, channels):
    out = bytearray(len(src))
    p = 0
    for c in range(channels):
        prev = 0
        for i in range(c, len(src), channels):
            prev = (prev - src[p]) & 0xFF
            p += 1
            out[i] = prev
    return bytes(out)


def une8(src, pos, e9=False):
    out = bytearray(src)
    i = 0
    while i <= len(out) - 5:
        if out[i] == 0xE8 or (e9 and out[i] == 0xE9):
            cur = pos + i + 1
            a = struct.unpack("<i", out[i + 1:i + 5])[0]
            if a < 0 and cur >= -a:
                out[i + 1:i + 5] = le32(a + 0x1000000)
            elif 0 <= a < 0x1000000:
                out[i + 1:i + 5] = le32(a - cur)
            i += 4
        i += 1
    return bytes(out)


def unarm(src, pos):
    out = bytearray(src)
    for i in range(0, len(out) - 3, 4):
        if out[i + 3] == 0xEB:
            a = int.from_bytes(out[i:i + 3], "little") - (pos + i) // 4
            out[i:i + 3] = (a & 0xFFFFFF).to_bytes(3, "little")
    return bytes(out)


LZ_A = [("lit", b"abcdefgh, hello archive "), ("match", 24, 20),
        ("lit", b"XYZ"), ("match", 3, 9), ("rep", 1, 12), ("last",),
        ("lit", b"0123456789"), ("match", 70, 30)]
LZ_B = [("lit", b"second block "), ("match", 90, 40), ("rep", 0, 5),
        ("match", 13, 13), ("lit", b"end\n")]

# --------------------------------------------------------------------------
# RAR 1.5 - 4
# --------------------------------------------------------------------------
R4SIG = b"Rar!\x1a\x07\0"
DOST = (ZDATE << 16) | ZTIME


def r4block(typ, flags, body, data=b""):
    head = bytes([typ]) + le16(flags) + le16(7 + len(body)) + body
    return le16(crc32(head) & 0xFFFF) + head + data


def r4file(name, data, plain=None, method=0x30, flags=0, attr=0o100644,
           host=3, tail=b"", psize=None, usize=None, crc=None, high=None,
           typ=0x74, namelen=None):
    plain = data if plain is None else plain
    body = struct.pack(
        "<IIBIIBBHI", len(data) if psize is None else psize,
        len(plain) if usize is None else usize, host,
        crc32(plain) if crc is None else crc, DOST, 29, method,
        len(name) if namelen is None else namelen, attr)
    if high:
        flags |= 0x100
        body += struct.pack("<II", *high)
    return r4block(typ, flags | 0x8000, body + name + tail, data)


def rar4(*blocks, flags=0):
    return (R4SIG + r4block(0x73, flags, bytes(6)) + b"".join(blocks)
            + r4block(0x7B, 0x4000, b""))


def forge(length, want):
    """A RARVM program with given length and CRC32 and a valid XOR byte.

    libarchive recognises the standard filters by exactly these values."""
    back = want ^ 0xFFFFFFFF
    for _ in range(4):
        idx = CRCREV[back >> 24]
        back = (((back ^ CRCTAB[idx]) << 8) & 0xFFFFFFFF) | idx
    for t in range(1 << 18):
        pre = bytes([t & 0xFF, 0, (t >> 8) & 0xFF, t >> 16]) + bytes(
            length - 8)
        b = pre + le32((crc32(pre) ^ 0xFFFFFFFF) ^ back)
        x = 0
        for c in b:
            x ^= c
        if x == 0:
            return b
    raise ValueError("no program found")


def vmnum(bits, v):
    if v < 16:
        bits.put(0, 2)
        bits.put(v, 4)
    elif v < 256:
        bits.put(1, 2)
        bits.put(v, 8)
    elif v < 65536:
        bits.put(2, 2)
        bits.put(v, 16)
    else:
        bits.put(3, 2)
        bits.put(v, 32)


def vmfilter(number, start, length, prog=None, regs=None):
    b = Bits()
    flags = 0xA0
    vmnum(b, number)
    vmnum(b, start)
    vmnum(b, length)
    if regs:
        flags |= 0x10
        b.put(sum(1 << r for r in regs), 7)
        for r in sorted(regs):
            vmnum(b, regs[r])
    if prog:
        vmnum(b, len(prog))
        for c in prog:
            b.put(c, 8)
    code = b.tobytes() + b"\0"
    n = len(code)
    if n <= 6:
        head = bytes([flags | (n - 1)])
    elif n < 263:
        head = bytes([flags | 6, n - 7])
    else:
        head = bytes([flags | 7]) + struct.pack(">H", n)
    return ("filter", [(c, 8) for c in head + code])


@seed("rar.valid__stored-unicode-exttime-symlink")
def _():
    uni = b"a__.t\0" + b"\x04\x27a\xe9\x00\x41\x00"
    ext = le16(0xB890) + b"\1\2\3" + le32(DOST) + le32(DOST) + b"\x05"
    return rar4(
        r4file(b"CMT", b"a comment", typ=0x7A, attr=0),
        r4file(b"dir", b"", flags=0xE0, attr=0o40755),
        r4file(uni, TEXT[:60], flags=0x200, tail=b""),
        r4file(b"dir\\win.txt", b"windows", flags=0x1000, attr=0x20, host=2,
               tail=ext),
        r4file(b"large.txt", b"64-bit sizes", high=(0, 0)),
        r4file(b"link", b"dir/win.txt", attr=0o120777))


@seed("rar.valid__lz-two-huffman-tables")
def _():
    a = LZ_A + [("short", 5), ("short", 60)]
    plain = expand(a + LZ_B)
    return rar4(r4file(b"lz.txt", pack3([a, LZ_B]), plain, 0x33))


@seed("rar.valid__ppmd-block")
def _():
    # Order 6, 1 MiB; an all-zero range coder stream decodes to zero bytes.
    return rar4(r4file(b"ppmd.bin", b"\xa5\x00" + bytes(120), bytes(300),
                       0x35))


@seed("rar.valid__vm-delta-and-e8-filters")
def _():
    d = bytes((i * 5) & 0x1F for i in range(90))
    e = CODE[:80]
    toks = [vmfilter(0, 0, 90, forge(29, 0x0E06077D), {0: 3}), ("lit", d),
            vmfilter(2, 0, 80, forge(53, 0xAD576887)), ("lit", e),
            ("lit", b"tail after filters")]
    plain = undelta(d, 3) + une8(e, 90) + b"tail after filters"
    return rar4(r4file(b"filters.bin", pack3([toks]), plain, 0x33))


@seed("rar.boundary__lz-longest-match-shortest-offset")
def _():
    toks = [("lit", b"A"), ("match", 1, 258), ("last",), ("rep", 0, 257),
            ("short", 1), ("short", 256), ("match", 700, 3),
            ("match", 772, 34), ("lit", b"Z")]
    plain = expand(toks)
    return rar4(r4file(b"", b""), r4file(b"max.bin", pack3([toks]), plain,
                                         0x31))


@seed("rar.boundary__ppmd-max-order-custom-escape")
def _():
    data = b"\xff\x00\x41" + NOISE
    return rar4(r4file(b"order64.bin", data, b"", 0x35, usize=2000, crc=0))


@seed("rar.semantic__split-volume-name-mismatch")
def _():
    return rar4(
        r4file(b"part.txt", TEXT[:50], flags=0x02, usize=100, crc=1),
        r4file(b"other.txt", TEXT[50:100], flags=0x11, usize=70, crc=2),
        r4file(b"solid.txt", pack3([LZ_B]), b"", 0x33, flags=0x10, usize=90,
               crc=3), flags=0x0009)


@seed("rar.malformed__name-longer-than-header")
def _():
    return rar4(r4file(b"ok.txt", b"fine"),
                r4file(b"bad.txt", b"data", namelen=0xFFFF, flags=0x1600))


@seed("rar.truncated__inside-lz-data")
def _():
    data = pack3([LZ_A, LZ_B])
    full = R4SIG + r4block(0x73, 0, bytes(6)) + r4file(
        b"cut.txt", data, expand(LZ_A + LZ_B), 0x33)
    return full[:-len(data) // 3]


@seed("rar.oversized__high-dword-sizes")
def _():
    data = pack3([LZ_A])
    return rar4(r4file(b"huge.bin", data, b"", 0x33, flags=0xC0,
                       psize=0xFFFFFFF0, usize=0xFFFFFFF0, crc=0,
                       high=(0x0FFFFFFF, 0x0FFFFFFF)))


# --------------------------------------------------------------------------
# RAR 5
# --------------------------------------------------------------------------
R5SIG = b"Rar!\x1a\x07\1\0"


def vint(n, width=0):
    out = bytearray()
    while True:
        c = n & 0x7F
        n >>= 7
        if n or len(out) + 1 < width:
            out.append(c | 0x80)
        else:
            out.append(c)
            return bytes(out)


def r5block(typ, body, extra=b"", data=None, flags=0, dsize=None, width=0):
    flags |= (1 if extra else 0) | (2 if data is not None else 0)
    h = vint(typ, width) + vint(flags, width)
    if extra:
        h += vint(len(extra), width)
    if data is not None:
        h += vint(len(data) if dsize is None else dsize, width)
    h += body + extra
    h = vint(len(h)) + h
    return le32(crc32(h)) + h + (data or b"")


def r5file(name, data, plain=None, method=0, dic=0, solid=0, fflags=4,
           attr=0o100644, extra=b"", typ=2, usize=None, crc=None, dsize=None,
           width=0):
    plain = data if plain is None else plain
    body = vint(fflags, width)
    body += vint(len(plain or b"") if usize is None else usize, width)
    body += vint(attr, width)
    if fflags & 2:
        body += le32(1700000000)
    if fflags & 4:
        body += le32(crc32(plain or b"") if crc is None else crc)
    body += vint(solid << 6 | method << 7 | dic << 10, width)
    body += vint(1, width) + vint(len(name), width) + name
    return r5block(typ, body, extra, data, dsize=dsize, width=width)


def r5rec(typ, data):
    b = vint(typ) + data
    return vint(len(b)) + b


def rar5(*blocks, aflags=0, extra=b""):
    return (R5SIG + r5block(1, vint(aflags), extra) + b"".join(blocks)
            + r5block(5, vint(0)))


def blake2sp(data):
    def node(d, off, depth, last):
        return hashlib.blake2s(d, fanout=8, depth=2, leaf_size=0,
                               node_offset=off, node_depth=depth,
                               inner_size=32, last_node=last).digest()
    lanes = [b""] * 8
    for i in range(0, len(data), 64):
        lanes[i // 64 % 8] += data[i:i + 64]
    return node(b"".join(node(d, i, 0, i == 7)
                         for i, d in enumerate(lanes)), 0, 1, True)


def r5filter(start, length, typ, channels=0):
    f = []
    for v in (start, length):
        n = max(1, (v.bit_length() + 7) // 8)
        f.append((n - 1, 2))
        f += [(c, 8) for c in v.to_bytes(n, "little")]
    f.append((typ, 3))
    if typ == 0:
        f.append((channels - 1, 5))
    return ("filter", f)


def redir(kind, target, flags=0):
    return r5rec(5, vint(kind) + vint(flags) + vint(len(target)) + target)


@seed("rar5.valid__stored-all-extra-records")
def _():
    t = le32(1700000000)
    extra = (r5rec(2, vint(0) + blake2sp(TEXT))
             + r5rec(3, vint(0x1F) + t * 3 + le32(123456789) * 3)
             + r5rec(4, vint(0) + vint(2))
             + r5rec(6, vint(15) + b"\x04user\x05group" + vint(1000)
                     + vint(1000)))
    locator = r5rec(1, vint(1) + vint(0))
    return rar5(
        r5file(b"CMT", b"comment\0", typ=3, attr=0),
        r5file(b"dir", None, fflags=1, attr=0o40755),
        r5file(b"dir/a.txt", TEXT, fflags=6, extra=extra),
        r5file(b"sym", None, fflags=0, attr=0o120777,
               extra=redir(1, b"dir/a.txt")),
        r5file(b"hard", None, fflags=0, extra=redir(4, b"dir/a.txt")),
        extra=locator)


@seed("rar5.valid__lz-second-block-reuses-table")
def _():
    return rar5(r5file(b"lz.txt", pack5([LZ_A, LZ_B]), expand(LZ_A + LZ_B),
                       method=3))


@seed("rar5.valid__delta-e8e9-arm-filters")
def _():
    d = bytes((i * 5) & 0x1F for i in range(96))
    e = CODE[:80]
    arm = b"".join((0x400 + i).to_bytes(3, "little") + b"\xeb"
                   for i in range(12))
    toks = [r5filter(0, 96, 0, 3), ("lit", d), r5filter(0, 80, 2),
            ("lit", e), r5filter(0, 48, 3), ("lit", arm), ("lit", b"tail")]
    plain = undelta(d, 3) + une8(e, 96, True) + unarm(arm, 176) + b"tail"
    return rar5(r5file(b"filters.bin", pack5([toks]), plain, method=5))


@seed("rar5.valid__solid-match-into-previous-file")
def _():
    one = expand(LZ_A)
    toks = [("lit", b"solid:"), ("match", len(one), 60), ("match", 40, 17),
            ("lit", b".")]
    two = expand(toks, one)
    return rar5(r5file(b"one.txt", pack5([LZ_A]), one, method=3),
                r5file(b"two.txt", pack5([toks]), two, method=3, solid=1),
                aflags=4)


@seed("rar5.boundary__eight-byte-vints")
def _():
    return rar5(r5file(b"wide.txt", b"padded vint fields", width=8),
                r5file(b"z", b"", width=7),
                r5file(b"n" * 200, b"1", width=2))


@seed("rar5.boundary__shortest-filter-most-channels")
def _():
    toks = [r5filter(0, 4, 0, 32), ("lit", b"\1\2\3\4"),
            r5filter(2, 5, 1), ("lit", b"ab\xe8\x10\0\0\0"),
            ("match", 1, 2), ("match", 4, 5), ("rep", 3, 2),
            ("match", 1, 600), ("match", 256, 4), ("match", 257, 4)]
    plain = (undelta(b"\1\2\3\4", 32) + b"ab" + une8(b"\xe8\x10\0\0\0", 6)
             + expand(toks)[11:])
    return rar5(r5file(b"limits.bin", pack5([toks]), plain, method=1))


@seed("rar5.semantic__wrong-size-hash-and-redirect-data")
def _():
    return rar5(
        r5file(b"short.txt", pack5([LZ_A, LZ_B]), b"", method=3, usize=50,
               crc=0x11111111),
        r5file(b"hash.txt", TEXT, crc=5, extra=r5rec(2, vint(0)
                                                     + bytes(32))),
        r5file(b"link", b"link with data", attr=0o100644,
               extra=redir(4, b"missing")),
        r5file(b"dir", b"dir with data", fflags=5))


@seed("rar5.malformed__extra-record-overruns-area")
def _():
    bad = (r5rec(3, vint(0x1F) + b"\1\2") + vint(100) + vint(5) + vint(9)
           + vint(0) + vint(90) + b"abc")
    return rar5(r5file(b"ok.txt", b"fine"),
                r5file(b"bad.txt", b"data", extra=bad),
                r5file(b"block.bin", b"\xff\x00\x10" + NOISE[:40], b"",
                       method=3, usize=100))


@seed("rar5.truncated__inside-second-lz-block")
def _():
    data = pack5([LZ_A, LZ_B])
    f = r5file(b"cut.txt", data, expand(LZ_A + LZ_B), method=3)
    return R5SIG + r5block(1, vint(0)) + f[:-12]


@seed("rar5.oversized__huge-packed-and-unpacked-size")
def _():
    return rar5(r5file(b"huge.bin", pack5([LZ_A, LZ_B]), b"", method=3,
                       dic=3, usize=1 << 50, dsize=1 << 45, crc=0))


# --------------------------------------------------------------------------
# xar
# --------------------------------------------------------------------------
XALG = {0: (None, 0), 1: ("sha1", 20), 2: ("md5", 16)}


class Xar:
    def __init__(self, alg=1):
        self.alg = alg
        self.style, self.base = XALG[alg]
        self.heap = b""

    def data(self, raw, mime="octet-stream", comp=None, tag="data", pre="",
             **over):
        comp = raw if comp is None else comp
        v = {"size": len(raw), "length": len(comp),
             "offset": self.base + len(self.heap)}
        self.heap += comp
        h = self.style or "sha1"
        v["asum"] = hashlib.new(h, comp).hexdigest()
        v["esum"] = hashlib.new(h, raw).hexdigest()
        v.update(over)
        return (f'<{tag}>{pre}<length>{v["length"]}</length>'
                f'<offset>{v["offset"]}</offset><size>{v["size"]}</size>'
                f'<encoding style="application/{mime}"/>'
                f'<archived-checksum style="{h}">{v["asum"]}'
                f'</archived-checksum><extracted-checksum style="{h}">'
                f'{v["esum"]}</extracted-checksum></{tag.split()[0]}>')

    def build(self, files, hsize=28, usize=None, close="</toc></xar>"):
        x = '<?xml version="1.0" encoding="UTF-8"?>\n<xar><toc>'
        x += "<creation-time>2024-01-02T03:04:05Z</creation-time>"
        if self.style:
            x += (f'<checksum style="{self.style}"><offset>0</offset>'
                  f'<size>{self.base}</size></checksum>')
        xml = (x + files + close).encode()
        z = zlib.compress(xml, 9)
        hdr = b"xar!" + struct.pack(">HHQQI", hsize, 1, len(z),
                                    len(xml) if usize is None else usize,
                                    self.alg)
        dig = hashlib.new(self.style, z).digest() if self.style else b""
        return hdr + bytes(hsize - 28) + z + dig + self.heap


def xfile(fid, name, inner="", typ="<type>file</type>", mode="0644"):
    return (f'<file id="{fid}"><name>{name}</name>{typ}<mode>{mode}</mode>'
            f'{inner}</file>')


XDIR = "<type>directory</type>"
XMETA = ("<uid>1000</uid><user>user</user><gid>1000</gid><group>group"
         "</group><atime>2024-01-02T03:04:05Z</atime>"
         "<mtime>2024-01-02T03:04:05Z</mtime>"
         "<ctime>2024-01-02T03:04:05Z</ctime>"
         "<inode>42</inode><deviceno>2049</deviceno>")


@seed("xar.valid__gzip-sha1-nested-base64-name")
def _():
    x = Xar(1)
    d = x.data(TEXT, "x-gzip", zlib.compress(TEXT))
    b64 = ('<file id="3"><name enctype="base64">Y2Fmw6kudHh0</name>'
           '<type>file</type><mode>0600</mode>'
           + x.data(b"stored", "octet-stream") + "</file>")
    return x.build(xfile(1, "dir", XMETA + xfile(2, "a.txt", XMETA + d)
                         + b64, XDIR, "0755"))


@seed("xar.valid__bzip2-md5-hardlinks")
def _():
    x = Xar(2)
    d = x.data(TEXT, "x-bzip2", bz2.compress(TEXT))
    return x.build(
        xfile(1, "orig", d, '<type link="original">hardlink</type>')
        + xfile(2, "copy", "", '<type link="1">hardlink</type>'))


@seed("xar.valid__lzma-and-xz-no-toc-checksum")
def _():
    x = Xar(0)
    a = x.data(TEXT, "x-lzma", lzma.compress(
        TEXT, format=lzma.FORMAT_ALONE, filters=[LZ1]))
    b = x.data(TEXT, "x-xz", lzma.compress(TEXT, filters=[LZ2]))
    return x.build(xfile(1, "a", a) + xfile(2, "b", b))


@seed("xar.valid__xattrs-flags-devices-symlink")
def _():
    x = Xar(1)
    ea = x.data(b"attribute value", "x-gzip",
                zlib.compress(b"attribute value"), tag="ea",
                pre="<name>user.test</name><fstype>ext3</fstype>")
    d = x.data(b"body")
    flags = ("<flags><UserNoDump/><UserImmutable/><SystemArchived/></flags>"
             "<ext2><NoDump/><Immutable/><SynchronousUpdates/></ext2>")
    dev = "<device><major>1</major><minor>3</minor></device>"
    return x.build(
        xfile(1, "f", ea + d + flags)
        + xfile(2, "l", '<link type="file">f</link>',
                "<type>symlink</type>", "0777")
        + xfile(3, "c", dev, "<type>character special</type>")
        + xfile(4, "b", dev, "<type>block special</type>")
        + xfile(5, "p", "", "<type>fifo</type>")
        + xfile(6, "s", "", "<type>socket</type>"))


@seed("xar.boundary__zero-sizes-and-long-header")
def _():
    x = Xar(1)
    a = x.data(b"", "x-gzip", zlib.compress(b""))
    b = x.data(b"")
    c = x.data(b"1")
    return x.build(xfile(0, "", a, mode="0") + xfile(1, "e", b, mode="7777")
                   + xfile(18446744073709551615, "one", c
                           + "<uid>4294967295</uid><gid>0</gid>"
                           "<mtime>1970-01-01T00:00:00Z</mtime>"), hsize=64)


@seed("xar.boundary__directories-nested-64-deep")
def _():
    x = Xar(1)
    inner = xfile(100, "leaf", x.data(b"deep"))
    for i in range(64, 0, -1):
        inner = xfile(i, "d", inner, XDIR, "0755")
    return x.build(inner)


@seed("xar.semantic__overlapping-heap-wrong-checksums")
def _():
    x = Xar(1)
    z = zlib.compress(TEXT)
    a = x.data(TEXT, "x-gzip", z, esum="0" * 40)
    b = x.data(TEXT, "x-bzip2", z, offset=25, size=3)
    c = x.data(b"abc", asum="f" * 40, length=2)
    return x.build(xfile(1, "a", a) + xfile(1, "same-id", b)
                   + xfile(3, "c", c)
                   + xfile(4, "h", "", '<type link="99">hardlink</type>')
                   + xfile(5, "dir", c, XDIR))


@seed("xar.malformed__illegal-values-and-unclosed-xml")
def _():
    x = Xar(1)
    a = x.data(b"fine")
    b = x.data(TEXT, "x-unknown", size="-12x", offset="abc")
    bad = ('<file id="zz"><name enctype="base64">!!*=</name><mode>98z</mode>'
           '<mtime>2024-99-99Tzz</mtime><unknown><x/></unknown>' + b)
    return x.build(xfile(1, "ok", a) + bad, close="</toc>")


@seed("xar.truncated__inside-gzip-heap-data")
def _():
    x = Xar(1)
    comp = zlib.compress(NOISE + TEXT)
    return x.build(xfile(1, "cut", x.data(
        NOISE + TEXT, "x-gzip", comp)))[:-len(comp) // 2]


@seed("xar.oversized__heap-length-beyond-input")
def _():
    x = Xar(1)
    a = x.data(TEXT, "x-gzip", zlib.compress(TEXT), size=1 << 61,
               length=1 << 60)
    b = x.data(b"x", offset=1 << 59, size=1 << 62, length=1 << 62)
    return x.build(xfile(1, "huge", a) + xfile(2, "far", b))


# --------------------------------------------------------------------------
# ISO 9660 (the reader wants at least 24 sectors before it accepts an image)
# --------------------------------------------------------------------------
SEC = 2048
DATE7 = bytes([124, 1, 2, 3, 4, 5, 0])


def both16(n):
    return struct.pack("<H", n) + struct.pack(">H", n)


def both32(n):
    return struct.pack("<I", n) + struct.pack(">I", n)


def dirrec(name, lba, size, flags=0, su=b""):
    b = (b"\0" + both32(lba) + both32(size) + DATE7 + bytes([flags, 0, 0])
         + both16(1) + bytes([len(name)]) + name)
    if len(name) % 2 == 0:
        b += b"\0"
    b += su
    if len(b) % 2 == 0:
        b += b"\0"
    return bytes([len(b) + 1]) + b


def voldesc(typ, root, total, esc=b""):
    v = bytearray(SEC)
    v[0] = typ
    v[1:7] = b"CD001\1"
    v[8:72] = b" " * 64
    v[40:44] = b"SEED"
    v[80:88] = both32(total)
    v[88:88 + len(esc)] = esc
    v[120:132] = both16(1) + both16(1) + both16(SEC)
    v[132:140] = both32(10)
    v[140:144] = struct.pack("<I", 19)
    v[148:152] = struct.pack(">I", 20)
    v[156:190] = dirrec(b"\0", root, SEC, 2)
    v[190:813] = b" " * 623
    v[813:881] = (b"2024010203040500\0") * 4
    v[881] = 1
    return bytes(v)


def iso(sectors, total=26, claim=None, extra=()):
    img = bytearray(total * SEC)
    vds = [voldesc(1, 21, claim or total), *extra,
           b"\xffCD001\1" + bytes(SEC - 7)]
    allsec = {16 + i: v for i, v in enumerate(vds)}
    allsec[19] = b"\1\0" + struct.pack("<IH", 21, 1) + b"\0\0"
    allsec[20] = b"\1\0" + struct.pack(">IH", 21, 1) + b"\0\0"
    allsec.update(sectors)
    for lba, data in allsec.items():
        if lba * SEC + len(data) > len(img):
            raise ValueError("image too small")
        img[lba * SEC:lba * SEC + len(data)] = data
    return bytes(img)


def susp(sig, data=b"", length=None):
    return sig + bytes([len(data) + 4 if length is None else length,
                        1]) + data


def px(mode, nlink=1, ino=1):
    return susp(b"PX", both32(mode) + both32(nlink) + both32(1000)
                + both32(1000) + both32(ino))


def nm(name, flags=0):
    return susp(b"NM", bytes([flags]) + name)


def ce(lba, off, size):
    return susp(b"CE", both32(lba) + both32(off) + both32(size))


SP = susp(b"SP", b"\xbe\xef\0")
TF = susp(b"TF", b"\x0e" + DATE7 * 3)


def dots(me, parent, su=b"", su2=b""):
    return (dirrec(b"\0", me, SEC, 2, su)
            + dirrec(b"\1", parent, SEC, 2, su2))


RRDIR = px(0o40755, 2)
RRROOT = SP + RRDIR + TF


@seed("iso9660.valid__rockridge-symlink-hardlink-device")
def _():
    rid = b"RRIP_1991A"
    er = susp(b"ER", bytes([len(rid), 4, 4, 1]) + rid + b"descsrc.")
    sl = susp(b"SL", b"\0" + b"\x08\0" + b"\x04\0" + b"\0\3sub" + b"\0\5a.txt")
    root = dots(21, 21, RRROOT + ce(22, 0, len(er)), RRDIR)
    root += dirrec(b"A.TXT;1", 24, len(TEXT), 0,
                   px(0o100644, 2, 7) + TF + nm(b"a.txt"))
    root += dirrec(b"B.TXT;1", 24, len(TEXT), 0,
                   px(0o100644, 2, 7) + nm(b"hard link.txt"))
    root += dirrec(b"DEV", 0, 0, 0, px(0o20600) + nm(b"dev")
                   + susp(b"PN", both32(1) + both32(3)))
    root += dirrec(b"LINK", 0, 0, 0, px(0o120777) + nm(b"link") + sl)
    root += dirrec(b"SUB", 23, SEC, 2, RRDIR + nm(b"sub"))
    sub = dots(23, 21, RRDIR, RRDIR) + dirrec(
        b"C.TXT;1", 25, 9, 0, px(0o100600, 1, 8) + nm(b"c.txt"))
    return iso({21: root, 22: er, 23: sub, 24: TEXT, 25: b"sub file\n"})


@seed("iso9660.valid__joliet-unicode-names")
def _():
    def u(s):
        return s.encode("utf-16-be")
    root = dots(21, 21) + dirrec(b"LONGNA_1.TXT;1", 24, len(TEXT))
    jol = dots(22, 22)
    jol += dirrec(u("Long n\u00e4me \u65e5\u672c.txt;1"), 24, len(TEXT))
    jol += dirrec(u("Sub Dir"), 23, SEC, 2)
    sub = dots(23, 22) + dirrec(u("inner.bin"), 25, 100)
    return iso({21: root, 22: jol, 23: sub, 24: TEXT, 25: NOISE[:100]},
               extra=[voldesc(2, 22, 26, b"%/E")])


@seed("iso9660.valid__zisofs-with-hole-block")
def _():
    size = 70000
    blocks = [zlib.compress((TEXT * 100)[:32768], 9), b"",
              zlib.compress(b"end." * ((size - 65536) // 4), 9)]
    ptr = 16 + 4 * 4
    ptrs = [ptr]
    for b in blocks:
        ptr += len(b)
        ptrs.append(ptr)
    z = (b"\x37\xe4\x53\x96\xc9\xdb\xd6\x07" + le32(size) + b"\4\x0f\0\0"
         + b"".join(le32(p) for p in ptrs) + b"".join(blocks))
    zf = susp(b"ZF", b"pz\4\x0f" + both32(size))
    root = dots(21, 21, RRROOT, RRDIR) + dirrec(
        b"Z.TXT;1", 24, len(z), 0, px(0o100644) + nm(b"z.txt") + zf)
    return iso({21: root, 24: z})


@seed("iso9660.valid__multi-extent-el-torito")
def _():
    boot = bytearray(SEC)
    boot[0:7] = b"\0CD001\1"
    boot[7:30] = b"EL TORITO SPECIFICATION"
    boot[71:75] = struct.pack("<I", 22)
    cat = bytearray(64)
    cat[0] = 1
    cat[30:32] = b"\x55\xaa"
    cat[28:30] = le16((0x10000 - 0xAA55 - 1) & 0xFFFF)
    cat[32] = 0x88
    cat[38:40] = le16(4)
    cat[40:44] = le32(23)
    body = (TEXT * 8)[:SEC]
    root = dots(21, 21) + dirrec(b"BIG.BIN;1", 24, SEC, 0x80)
    root += dirrec(b"BIG.BIN;1", 25, 500)
    root += dirrec(b"BOOT.IMG;1", 23, 512)
    return iso({21: root, 22: bytes(cat), 23: NOISE, 24: body,
                25: NOISE + TEXT[:100]}, extra=[bytes(boot)])


@seed("iso9660.boundary__continued-name-ends-at-sector-end")
def _():
    rest = nm(b"y" * 155)
    off = SEC - len(rest)
    root = dots(21, 21, RRROOT, RRDIR)
    root += dirrec(b"EMPTY.;1", 0, 0, 0, px(0o100644) + nm(b""))
    root += dirrec(b"N.TXT;1", 24, 1, 0, px(0o100644) + nm(b"x" * 100, 1)
                   + ce(23, off, len(rest)))
    root += dirrec(b"LAST.;1", 25, SEC, 0, px(0o107777, 0) + nm(b"last"))
    return iso({21: root, 23: bytes(off) + rest, 24: b"1",
                25: (NOISE * 6)[:SEC]})


@seed("iso9660.boundary__relocated-deep-directory")
def _():
    root = dots(21, 21, RRROOT, RRDIR)
    root += dirrec(b"DEEP", 24, 0, 0, RRDIR + nm(b"deep")
                   + susp(b"CL", both32(23)))
    root += dirrec(b"RR_MOVED", 22, SEC, 2, RRDIR + nm(b"rr_moved"))
    moved = dots(22, 21, RRDIR, RRDIR) + dirrec(
        b"DEEP", 23, SEC, 2, RRDIR + nm(b"deep") + susp(b"RE"))
    deep = dots(23, 22, RRDIR, RRDIR + susp(b"PL", both32(21))) + dirrec(
        b"F.TXT;1", 25, 5, 0, px(0o100644) + nm(b"f.txt"))
    return iso({21: root, 22: moved, 23: deep, 25: b"moved"})


@seed("iso9660.semantic__directory-loop-and-shared-extents")
def _():
    root = dots(21, 21, RRROOT, RRDIR)
    root += dirrec(b"LOOP", 22, SEC, 2, RRDIR + nm(b"loop"))
    root += dirrec(b"A.;1", 24, 900, 0, px(0o100644, 1, 5) + nm(b"a"))
    root += dirrec(b"B.;1", 24, 100, 0, px(0o40755, 3, 5) + nm(b"b"))
    root += dirrec(b"Z.;1", 24, 900, 0, px(0o100644) + nm(b"z")
                   + susp(b"ZF", b"pz\4\x0f" + both32(5000)))
    # CE area that points back to itself
    loop_ce = ce(23, 0, 28)
    sub = dots(22, 21, RRDIR, RRDIR)
    sub += dirrec(b"BACK", 21, SEC, 2, RRDIR + nm(b"back"))
    sub += dirrec(b"C.;1", 25, 10, 0, px(0o100644) + loop_ce)
    return iso({21: root, 22: sub, 23: loop_ce, 24: NOISE + TEXT,
                25: b"0123456789"})


@seed("iso9660.malformed__illegal-susp-lengths")
def _():
    root = dots(21, 21, RRROOT, RRDIR)
    root += dirrec(b"OK.;1", 24, 20, 0, px(0o100644) + nm(b"ok"))
    root += dirrec(b"PX.;1", 24, 20, 0, susp(b"PX", both32(0o100644))
                   + susp(b"TF", b"\xff\1\2\3") + susp(b"NM"))
    root += dirrec(b"SL.;1", 24, 0, 0, px(0o120777)
                   + susp(b"SL", b"\0\0\xc8ab\xff\x01"))
    root += dirrec(b"ZF.;1", 24, 20, 0, susp(b"ZF", b"xx\1\x40" + b"\xff" * 8)
                   + susp(b"NM", b"\0over", length=250))
    root += dirrec(b"ZERO.;1", 24, 20, 0, susp(b"NM", b"\0abc", length=0))
    return iso({21: root, 24: TEXT})


@seed("iso9660.truncated__inside-file-data")
def _():
    root = dots(21, 21, RRROOT, RRDIR) + dirrec(
        b"CUT.TXT;1", 24, 4000, 0, px(0o100644) + nm(b"cut.txt"))
    return iso({21: root, 24: (TEXT * 12)[:4000]})[:24 * SEC + 1000]


@seed("iso9660.oversized__four-gigabyte-file-and-volume")
def _():
    zf = susp(b"ZF", b"pz\4\x11" + both32(0xFFFFFFFF))
    z = (b"\x37\xe4\x53\x96\xc9\xdb\xd6\x07" + le32(0xFFFFFFFF)
         + b"\4\x11\0\0" + le32(0x20014) + le32(0xFFFFFFF0))
    root = dots(21, 21, RRROOT, RRDIR)
    root += dirrec(b"BIG.;1", 24, 0xFFFFF000, 0, px(0o100644) + nm(b"big"))
    root += dirrec(b"Z.;1", 25, 0xFFFFF000, 0, px(0o100644) + nm(b"z") + zf)
    return iso({21: root, 24: TEXT, 25: z}, claim=0xFFFFFFF0)


# --------------------------------------------------------------------------
def main():
    if len(sys.argv) != 2:
        print("usage: generate.py OUTPUT_DIRECTORY", file=sys.stderr)
        return 2
    written = 0
    for name, fn in SEEDS:
        try:
            data = fn()
            if len(data) >= 65536:
                raise ValueError("seed is too large: %d bytes" % len(data))
            with open(os.path.join(sys.argv[1], name), "wb") as f:
                f.write(data)
            written += 1
        except Exception as exc:
            print("%s: %s: %s" % (name, type(exc).__name__, exc),
                  file=sys.stderr)
    print("wrote %d of %d seeds" % (written, len(SEEDS)))
    return 0 if written else 1


if __name__ == "__main__":
    sys.exit(main())
```