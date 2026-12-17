```python
#!/usr/bin/env python3
"""Generate deterministic libarchive fuzzing seeds (zip, 7zip, rar, rar5, xar, iso9660)."""
import base64
import bz2
import hashlib
import hmac
import lzma
import os
import sys
import zlib
from struct import pack

SEEDS = []


def seed(name):
    def deco(fn):
        SEEDS.append((name, fn))
        return fn
    return deco


TEXT = b"The quick brown fox jumps over the lazy dog. " * 6
SMALL = b"hello libarchive\n"
CODE = b"\x55\x89\xe5\xe8\x10\x00\x00\x00\x90\x90\xe9\x20\x00\x00\x00\xc3" * 8


def crc32(b):
    return zlib.crc32(b) & 0xFFFFFFFF


def make_crc_table():
    t = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ (0xEDB88320 if c & 1 else 0)
        t.append(c)
    return t


CRCT = make_crc_table()


def raw_deflate(b):
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(b) + c.flush()


LZ1 = {"id": lzma.FILTER_LZMA1, "dict_size": 1 << 16, "lc": 3, "lp": 0, "pb": 2}
LZ1_PROPS = b"\x5d" + pack("<I", 1 << 16)


def lzma1(b, pre=None):
    return lzma.compress(b, format=lzma.FORMAT_RAW, filters=(pre or []) + [LZ1])


def lzma2(b, dict_size, pre=None):
    f = {"id": lzma.FILTER_LZMA2, "dict_size": dict_size}
    return lzma.compress(b, format=lzma.FORMAT_RAW, filters=(pre or []) + [f])


# --------------------------------------------------------------------------
# AES-256 (encryption only), used for WinZip AES entries
# --------------------------------------------------------------------------
def make_sbox():
    sb = [0] * 256
    p = q = 1
    while True:
        p = (p ^ (p << 1) ^ (0x1B if p & 0x80 else 0)) & 0xFF
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q
        for r in range(1, 5):
            x ^= ((q << r) | (q >> (8 - r))) & 0xFF
        sb[p] = x ^ 0x63
        if p == 1:
            break
    sb[0] = 0x63
    return sb


SBOX = make_sbox()


def xtime(a):
    return ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 0xFF


def aes_expand(key):
    nk = len(key) // 4
    rounds = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (rounds + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = [SBOX[x] for x in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = xtime(rcon)
        elif nk > 6 and i % nk == 4:
            t = [SBOX[x] for x in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(rounds + 1)]


def aes_block(rk, block):
    s = [a ^ b for a, b in zip(block, rk[0])]
    for rnd in range(1, len(rk)):
        s = [SBOX[x] for x in s]
        s = [s[((c + r) % 4) * 4 + r] for c in range(4) for r in range(4)]
        if rnd != len(rk) - 1:
            m = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                allx = a[0] ^ a[1] ^ a[2] ^ a[3]
                for r in range(4):
                    m.append(a[r] ^ allx ^ xtime(a[r] ^ a[(r + 1) % 4]))
            s = m
        s = [a ^ b for a, b in zip(s, rk[rnd])]
    return bytes(s)


def winzip_aes(data, password=b"secret"):
    salt = bytes(range(16))
    k = hashlib.pbkdf2_hmac("sha1", password, salt, 1000, 66)
    rk = aes_expand(k[:32])
    out = bytearray()
    for i in range(0, len(data), 16):
        ks = aes_block(rk, (i // 16 + 1).to_bytes(16, "little"))
        out += bytes(a ^ b for a, b in zip(data[i:i + 16], ks))
    mac = hmac.new(k[32:64], bytes(out), hashlib.sha1).digest()[:10]
    return salt + k[64:66] + bytes(out) + mac


def pkware_encrypt(data, check, password=b"secret"):
    k = [0x12345678, 0x23456789, 0x34567890]

    def step(c, b):
        return (c >> 8) ^ CRCT[(c ^ b) & 0xFF]

    def upd(b):
        k[0] = step(k[0], b)
        k[1] = ((k[1] + (k[0] & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        k[2] = step(k[2], k[1] >> 24)

    for b in password:
        upd(b)
    out = bytearray()
    for b in bytes(range(11)) + bytes([check]) + data:
        t = (k[2] | 2) & 0xFFFF
        out.append(b ^ (((t * (t ^ 1)) >> 8) & 0xFF))
        upd(b)
    return bytes(out)


# --------------------------------------------------------------------------
# ZIP
# --------------------------------------------------------------------------
ZT, ZD = 0x6000, 0x5A21


def zx(tag, data):
    return pack("<HH", tag, len(data)) + data


def zent(name, raw=b"", method=0, comp=None, **kw):
    if comp is None:
        if method == 8:
            comp = raw_deflate(raw)
        elif method == 12:
            comp = bz2.compress(raw)
        elif method == 14:
            comp = b"\x09\x14\x05\x00" + LZ1_PROPS + lzma1(raw)
        elif method == 95:
            comp = lzma.compress(raw, format=lzma.FORMAT_XZ)
        else:
            comp = raw
    e = dict(name=name, method=method, comp=comp, flags=2 if method == 14 else 0,
             crc=crc32(raw), csize=len(comp), usize=len(raw), lx=b"", cx=b"",
             attr=0o100644 << 16, comment=b"", dd=b"", ver=20, sig=b"PK\3\4")
    e.update(kw)
    return e


def zlocal(e):
    g = lambda k: e.get("l_" + k, e[k])
    return (e["sig"] + pack("<HHHHHIIIHH", e["ver"], g("flags"), g("method"), ZT, ZD,
                            g("crc"), g("csize"), g("usize"), len(e["name"]),
                            e.get("lxlen", len(e["lx"])))
            + e["name"] + e["lx"] + e["comp"] + e["dd"])


def zcentral(e, off):
    return (b"PK\1\2" + pack("<HHHHHHIIIHHHHHII", 0x031E, e["ver"], e["flags"],
                             e["method"], ZT, ZD, e["crc"], e["csize"], e["usize"],
                             len(e["name"]), len(e["cx"]), len(e["comment"]), 0, 0,
                             e["attr"], e.get("off", off))
            + e["name"] + e["cx"] + e["comment"])


def zeocd(n, size, off, comment=b""):
    return b"PK\5\6" + pack("<HHHHIIH", 0, 0, n, n, size, off, len(comment)) + comment


def zbuild(ents, comment=b"", eocd=True, zip64=False, count=None):
    body = cd = b""
    for e in ents:
        cd += zcentral(e, len(body))
        body += zlocal(e)
    n = len(ents) if count is None else count
    out = body + cd
    if not eocd:
        return out
    if zip64:
        pos = len(out)
        out += b"PK\6\6" + pack("<QHHIIQQQQ", 44, 45, 45, 0, 0, n, n, len(cd), len(body))
        out += b"PK\6\7" + pack("<IQI", 0, pos, 1)
        return out + zeocd(0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, comment)
    return out + zeocd(n, len(cd), len(body), comment)


@seed("zip.valid__deflate-bzip2-lzma-xz-methods")
def _():
    return zbuild([zent(b"stored.txt", SMALL), zent(b"deflate.txt", TEXT, 8),
                   zent(b"bzip2.txt", TEXT, 12, ver=46),
                   zent(b"lzma.txt", TEXT, 14, ver=63),
                   zent(b"xz.txt", TEXT, 95, ver=63)])


@seed("zip.valid__winzip-aes256-and-pkware-encryption")
def _():
    ax = zx(0x9901, pack("<H2sBH", 2, b"AE", 3, 8))
    ax0 = zx(0x9901, pack("<H2sBH", 1, b"AE", 3, 0))
    c = crc32(TEXT)
    return zbuild([
        zent(b"aes-deflate.txt", TEXT, 99, winzip_aes(raw_deflate(TEXT)), flags=1,
             crc=0, lx=ax, cx=ax, ver=51),
        zent(b"aes-stored.txt", SMALL, 99, winzip_aes(SMALL), flags=1, lx=ax0, cx=ax0, ver=51),
        zent(b"zipcrypto.txt", TEXT, 8, pkware_encrypt(raw_deflate(TEXT), c >> 24), flags=1),
        zent(b"zipcrypto-stored.txt", SMALL, 0,
             pkware_encrypt(SMALL, crc32(SMALL) >> 24), flags=1)])


@seed("zip.valid__streaming-zip64-data-descriptors")
def _():
    ents = []
    z64 = zx(1, pack("<QQ", 0, 0))
    xl = zx(0x6C78, b"\x07" + pack("<HHI", 0x031E, 0, 0o100755 << 16))
    for name, raw, m in ((b"dd64.txt", TEXT, 8), (b"stored-dd.bin", SMALL, 0)):
        comp = raw_deflate(raw) if m else raw
        big = m == 8
        dd = b"PK\7\x08" + pack("<IQQ" if big else "<III", crc32(raw), len(comp), len(raw))
        lim = 0xFFFFFFFF if big else 0
        ents.append(zent(name, raw, m, comp, flags=8, l_crc=0, l_csize=lim, l_usize=lim,
                         lx=(z64 if big else b"") + xl, dd=dd, ver=45))
    ents.append(zent(b"last.txt", SMALL, 8, lx=xl))
    return zbuild(ents, eocd=False)


@seed("zip.valid__zip64-eocd-unix-extras-symlink")
def _():
    nm = b"caf_.txt"
    ut = zx(0x5455, b"\x07" + pack("<III", 1600000000, 1600000001, 1600000002))
    ux = zx(0x7875, b"\x01\x04" + pack("<I", 1000) + b"\x04" + pack("<I", 100))
    up = zx(0x7075, b"\x01" + pack("<I", crc32(nm)) + "caf\u00e9.txt".encode())
    old = zx(0x5855, pack("<IIHH", 1600000000, 1600000001, 10, 20))
    nt = zx(0x000A, pack("<IHHQQQ", 0, 1, 24, *[132444736000000000] * 3))
    z64 = zx(1, pack("<QQ", len(TEXT), len(raw_deflate(TEXT))))
    return zbuild([
        zent(b"dir/", attr=(0o40755 << 16) | 16, lx=ut + ux, cx=ut[:4] + ut[4:]),
        zent(nm, SMALL, 8, lx=ut + ux + up, cx=up, comment=b"entry comment"),
        zent(b"dir/link", b"../caf_.txt", attr=0o120777 << 16, lx=old),
        zent("dir/\u65e5\u672c".encode(), SMALL, flags=0x800, lx=nt + zx(0x7855, pack("<HH", 5, 6))),
        zent(b"big64.txt", TEXT, 8, csize=0xFFFFFFFF, usize=0xFFFFFFFF, lx=z64, cx=z64, ver=45),
    ], comment=b"archive comment", zip64=True)


@seed("zip.boundary__ppmd8-minimum-order-and-memory")
def _():
    # order 2, 1 MiB, restore method 0; the code selects 'A' and then escapes.
    step = 0xFFFFFFFF // 257
    code = 0x41 * step + step - 1
    comp = pack("<H", 1) + pack(">I", code) + b"\xff" * 24
    return zbuild([zent(b"ppmd.txt", b"A", 98, comp, ver=63), zent(b"after.txt", SMALL)])


@seed("zip.boundary__empty-fields-eocd-at-search-window-edge")
def _():
    return zbuild([zent(b"", b""), zent(b"e", b"", 8), zent(b"b", b"", 12),
                   zent(b"l", b"", 14), zent(b"x", b"", 95),
                   zent(b"extra0", b"", lx=zx(0x5455, b""), cx=zx(0x7875, b"")),
                   zent(b"n" * 255, b"z")], comment=b"c" * (16384 - 22))


@seed("zip.semantic__local-and-central-headers-disagree")
def _():
    return zbuild([
        zent(b"method.txt", TEXT, 8, l_method=0, l_csize=5, l_usize=7),
        zent(b"crc.txt", SMALL, crc=0x12345678),
        zent(b"size.txt", TEXT, 8, usize=10, l_usize=len(TEXT) * 2),
        zent(b"overlap.txt", SMALL, off=0)])


@seed("zip.malformed__extra-overrun-and-invalid-deflate-block")
def _():
    return zbuild([
        zent(b"badblock.txt", TEXT, 8, b"\x07\xff\xff\x00" + raw_deflate(TEXT)),
        zent(b"extra.txt", SMALL, lx=pack("<HH", 0x7875, 200) + b"\x01\x04",
             cx=pack("<HH", 0x9901, 3) + b"\x01\x00A"),
        zent(b"badsig.txt", SMALL, sig=b"PK\3\5"),
        zent(b"lzmaprops.txt", TEXT, 14, b"\x09\x14\x06\x00\xff" + bytes(20))])


@seed("zip.truncated__streamed-xz-entry-cut-in-data")
def _():
    a = zlocal(zent(b"first.txt", TEXT, 8))
    b = zlocal(zent(b"cut.xz", bytes(range(256)) * 2, 95, ver=63))
    return a + b[:len(b) * 3 // 5]


@seed("zip.oversized__zip64-sizes-and-entry-count")
def _():
    z = zx(1, pack("<QQ", 1 << 62, 1 << 61))
    return zbuild([
        zent(b"huge.bin", SMALL, 0, csize=0xFFFFFFFF, usize=0xFFFFFFFF, lx=z, cx=z, ver=45),
        zent(b"huge-deflate.bin", TEXT, 8, csize=0xFFFFFFFF, usize=0xFFFFFFFF,
             lx=z, cx=z, ver=45)], zip64=True, count=1 << 40)


# --------------------------------------------------------------------------
# 7-Zip
# --------------------------------------------------------------------------
def n7(v):
    if v < 0x80:
        return bytes([v])
    for i in range(1, 8):
        if v < 1 << (7 * (i + 1)):
            top = ((0xFF << (8 - i)) & 0xFF) | (v >> (8 * i))
            return bytes([top]) + (v & ((1 << (8 * i)) - 1)).to_bytes(i, "little")
    return b"\xff" + pack("<Q", v)


def coder(mid, props=None, nin=1, nout=1):
    cx = nin != 1 or nout != 1
    b = len(mid) | (0x10 if cx else 0) | (0x20 if props is not None else 0)
    out = bytes([b]) + mid
    if cx:
        out += n7(nin) + n7(nout)
    if props is not None:
        out += n7(len(props)) + props
    return out


def folder(coders, binds=(), packed=()):
    out = n7(len(coders)) + b"".join(coders)
    for i, o in binds:
        out += n7(i) + n7(o)
    if len(packed) > 1:
        out += b"".join(n7(x) for x in packed)
    return out


def bits7(flags):
    out = bytearray((len(flags) + 7) // 8)
    for i, f in enumerate(flags):
        if f:
            out[i // 8] |= 0x80 >> (i % 8)
    return bytes(out)


def digests(crcs):
    vals = b"".join(pack("<I", c) for c in crcs if c is not None)
    if None in crcs:
        return b"\x0a\x00" + bits7([c is not None for c in crcs]) + vals
    return b"\x0a\x01" + vals


def streams(packs, folders, unpacks, crcs=None, subs=b"\x08\x00", pos=0):
    out = b"\x06" + n7(pos) + n7(len(packs)) + b"\x09" + b"".join(map(n7, packs)) + b"\0"
    out += b"\x07\x0b" + n7(len(folders)) + b"\0" + b"".join(folders)
    out += b"\x0c" + b"".join(map(n7, unpacks))
    if crcs:
        out += digests(crcs)
    return out + b"\0" + subs + b"\0"


def substreams(counts, sizes, crcs):
    return (b"\x08\x0d" + b"".join(map(n7, counts)) + b"\x09" + b"".join(map(n7, sizes))
            + digests(crcs) + b"\0")


def prop7(t, d):
    return bytes([t]) + n7(len(d)) + d


def files7(names, props=b"", count=None):
    nm = b"\0" + b"".join(n.encode("utf-16-le") + b"\0\0" for n in names)
    return (b"\x05" + n7(len(names) if count is None else count) + props
            + prop7(0x11, nm) + b"\0")


def times7(t, n):
    return prop7(t, b"\x01\x00" + pack("<Q", 132444736000000000) * n)


def attrs7(modes):
    return prop7(0x15, b"\x01\x00" + b"".join(
        pack("<I", (m << 16) | 0x8000 | (0x10 if m & 0o40000 and not m & 0o100000 else 0x20))
        for m in modes))


def arch7(packed, si, fi, encode=False):
    hdr = b"\x01" + (b"\x04" + si if si else b"") + fi + b"\0"
    if encode:
        z = lzma1(hdr)
        enc = b"\x17" + streams([len(z)], [folder([coder(M_LZMA, LZ1_PROPS)])], [len(hdr)],
                                [crc32(hdr)], b"", len(packed))
        packed += z
        hdr = enc
    start = pack("<QQI", len(packed), len(hdr), crc32(hdr))
    return b"7z\xbc\xaf\x27\x1c\x00\x04" + pack("<I", crc32(start)) + start + packed + hdr


M_COPY, M_DELTA, M_LZMA2 = b"\x00", b"\x03", b"\x21"
M_LZMA, M_X86, M_BCJ2 = b"\x03\x01\x01", b"\x03\x03\x01\x03", b"\x03\x03\x01\x1b"
M_PPMD, M_DEFLATE, M_BZ2 = b"\x03\x04\x01", b"\x04\x01\x08", b"\x04\x02\x02"


@seed("7zip.valid__lzma-x86-bcj-encoded-header")
def _():
    z = lzma1(CODE, [{"id": lzma.FILTER_X86}])
    f = folder([coder(M_LZMA, LZ1_PROPS), coder(M_X86)], [(1, 0)])
    si = streams([len(z)], [f], [len(CODE)] * 2, [crc32(CODE)])
    return arch7(z, si, files7(["prog.exe"], times7(0x14, 1) + attrs7([0o100755])), True)


@seed("7zip.valid__bcj2-four-packed-streams")
def _():
    a, b = b"start of code ", b" middle \xe8 plain tail of the program"
    main = a + b"\xe8" + b
    target = 0x1234
    out = a + b"\xe8" + pack("<I", (target - (len(a) + 5)) & 0xFFFFFFFF) + b
    call, jump = pack(">I", target), pack(">I", 0x2000)
    rc = b"\x00\x80\x00\x00\x00" + bytes(16)
    z = lzma1(main)
    f = folder([coder(M_LZMA, LZ1_PROPS), coder(M_BCJ2, None, 4, 1)], [(1, 0)], (0, 2, 3, 4))
    si = streams([len(z), len(call), len(jump), len(rc)], [f], [len(main), len(out)],
                 [crc32(out)])
    return arch7(z + call + jump + rc, si, files7(["bcj2.bin"], attrs7([0o100755])))


@seed("7zip.valid__ppmd-deflate-bzip2-copy-folders")
def _():
    ppmd = b"\x00" + bytes(160)          # code 0 always selects the first symbol
    parts = [ppmd, raw_deflate(TEXT), bz2.compress(TEXT), SMALL]
    fs = [folder([coder(M_PPMD, b"\x06" + pack("<I", 1 << 20))]), folder([coder(M_DEFLATE)]),
          folder([coder(M_BZ2)]), folder([coder(M_COPY)])]
    si = streams([len(p) for p in parts], fs, [200, len(TEXT), len(TEXT), len(SMALL)],
                 [None, crc32(TEXT), crc32(TEXT), crc32(SMALL)])
    pr = times7(0x12, 4) + times7(0x13, 4) + times7(0x14, 4) + attrs7([0o100644] * 4)
    return arch7(b"".join(parts), si, files7(["p.ppmd", "d.txt", "b.txt", "c.txt"], pr))


@seed("7zip.valid__lzma2-delta-solid-empty-anti-symlink")
def _():
    items = [TEXT, bytes(range(200)), b"one.txt"]
    raw = b"".join(items)
    z = lzma2(raw, 1 << 16, [{"id": lzma.FILTER_DELTA, "dist": 4}])
    f = folder([coder(M_LZMA2, b"\x08"), coder(M_DELTA, b"\x03")], [(1, 0)])
    si = streams([len(z)], [f], [len(raw)] * 2, None,
                 substreams([3], [len(i) for i in items[:-1]], [crc32(i) for i in items]))
    pr = (prop7(0x0E, bits7([0, 1, 0, 1, 0, 1])) + prop7(0x0F, bits7([0, 1, 1]))
          + prop7(0x10, bits7([0, 0, 1])) + prop7(0x19, bytes(3))
          + attrs7([0o100644, 0o40755, 0o100600, 0o100644, 0o120777, 0o100644]))
    return arch7(z, si, files7(["one.txt", "dir", "two.bin", "empty", "link", "anti"], pr))


@seed("7zip.boundary__nine-empty-files-bitmap-edge")
def _():
    pr = (prop7(0x0E, bits7([1] * 9)) + prop7(0x0F, bits7([1] * 8 + [0]))
          + prop7(0x14, b"\x00" + bits7([1] * 8 + [0]) + b"\x00" + pack("<Q", 0) * 7
                  + pack("<Q", (1 << 64) - 1)))
    return arch7(b"", b"", files7(["f%d" % i for i in range(8)] + ["d"], pr))


@seed("7zip.boundary__minimum-dictionary-maximum-delta-distance")
def _():
    raw = bytes((i * 7) & 0xFF for i in range(257))
    z = lzma2(raw, 4096, [{"id": lzma.FILTER_DELTA, "dist": 256}])
    f = folder([coder(M_LZMA2, b"\x00"), coder(M_DELTA, b"\xff")], [(1, 0)])
    si = streams([len(z)], [f], [len(raw)] * 2, None,
                 substreams([2], [1], [crc32(raw[:1]), crc32(raw[1:])]))
    return arch7(z, si, files7(["first-byte", "rest"]))


@seed("7zip.semantic__wrong-digests-and-unpack-size")
def _():
    z = raw_deflate(TEXT)
    si = streams([len(z)], [folder([coder(M_DEFLATE)])], [len(TEXT) + 50], None,
                 substreams([2], [len(TEXT) - 3], [0xDEADBEEF, 0]))
    return arch7(z, si, files7(["bad-crc.txt", "past-end.txt"], attrs7([0o100644, 0o120777])))


@seed("7zip.malformed__bind-pair-index-out-of-range")
def _():
    z = lzma1(TEXT)
    f = folder([coder(M_LZMA, LZ1_PROPS[:3]), coder(M_X86)], [(7, 5)])
    return arch7(z, streams([len(z)], [f], [len(TEXT)] * 2, [crc32(TEXT)]), files7(["x"]))


@seed("7zip.truncated__cut-inside-encoded-header")
def _():
    z = lzma2(TEXT, 1 << 16)
    si = streams([len(z)], [folder([coder(M_LZMA2, b"\x08")])], [len(TEXT)], [crc32(TEXT)])
    d = arch7(z, si, files7(["truncated-name.txt"], times7(0x14, 1)), True)
    return d[:-18]


@seed("7zip.oversized__huge-unpack-size")
def _():
    z = bz2.compress(TEXT)
    si = streams([len(z)], [folder([coder(M_BZ2)])], [1 << 62], None,
                 substreams([2], [1 << 61], [crc32(TEXT), 0]))
    return arch7(z, si, files7(["huge-a", "huge-b"], attrs7([0o100644] * 2)))


# --------------------------------------------------------------------------
# Huffman helpers shared by RAR 3 and RAR 5
# --------------------------------------------------------------------------
class Bits:
    def __init__(self):
        self.parts = []
        self.n = 0

    def put(self, v, n):
        if n:
            self.parts.append(format(v & ((1 << n) - 1), "0%db" % n))
            self.n += n

    def done(self):
        s = "".join(self.parts)
        s += "0" * (-len(s) % 8)
        return int(s, 2).to_bytes(len(s) // 8, "big") if s else b""


def flat(syms):
    syms = set(syms)
    width = max(1, (len(syms) - 1).bit_length()) if syms else 0
    return {s: width for s in syms}


def canon(lens):
    code = prev = 0
    out = {}
    for ln, s in sorted((ln, s) for s, ln in lens.items() if ln):
        code <<= ln - prev
        prev = ln
        out[s] = (code, ln)
        code += 1
    return out


def put_lengths(b, arr):
    toks = []
    i = 0
    while i < len(arr):
        j = i
        while j < len(arr) and arr[j] == arr[i]:
            j += 1
        run = j - i
        if arr[i] == 0 and run >= 3:
            run = min(run, 138)
            toks.append((19, run - 11, 7) if run >= 11 else (18, run - 3, 3))
            i += run
        elif i and arr[i] == arr[i - 1] and run >= 3:
            run = min(run, 138)
            toks.append((17, run - 11, 7) if run >= 11 else (16, run - 3, 3))
            i += run
        else:
            toks.append((arr[i], 0, 0))
            i += 1
    lens = flat(t[0] for t in toks)
    codes = canon(lens)
    for s in range(20):
        b.put(lens.get(s, 0), 4)
    for s, v, n in toks:
        b.put(*codes[s])
        b.put(v, n)


def emit(b, toks, sizes, tables=None):
    """toks: (table, symbol, ((value, bits), ...)). Returns the tables used."""
    if tables is None:
        tables = [flat(t[1] for t in toks if t[0] == k) for k in range(4)]
        put_lengths(b, [tables[k].get(s, 0) for k in range(4) for s in range(sizes[k])])
    codes = [canon(t) for t in tables]
    for t, s, extra in toks:
        b.put(*codes[t][s])
        for v, n in extra:
            b.put(v, n)
    return tables


def slot_of(v, table):
    best = 0
    for i, (base, _n) in enumerate(table):
        if base <= v:
            best = i
    return best, v - table[best][0], table[best][1]


DIST = [(i, 0) if i < 4 else ((2 | (i & 1)) << (i // 2 - 1), i // 2 - 1) for i in range(36)]
LEN3 = list(zip([0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56,
                 64, 80, 96, 112, 128, 160, 192, 224],
                [0] * 8 + [1] * 4 + [2] * 4 + [3] * 4 + [4] * 4 + [5] * 4))
SHORT3 = list(zip([0, 4, 8, 16, 32, 64, 128, 192], [2, 2, 3, 4, 5, 6, 6, 6]))
LEN5 = [(i, 0) if i < 8 else ((4 | (i & 3)) << (i // 4 - 1), i // 4 - 1) for i in range(44)]


def lz_tokens(ops, v5, out):
    """Translate LZ operations into tokens and append the decoded bytes to out."""
    toks = []
    old = [1, 1, 1, 1]
    last = 0
    for op in ops:
        if isinstance(op, bytes):
            toks += [(0, c, ()) for c in op]
            out += op
            continue
        kind = op[0]
        if kind == "filter":
            toks.append((0, 256 if v5 else 257, tuple(op[1])))
            continue
        if kind == "match":
            d, n = op[1:]
            if v5:
                s, r, w = slot_of(n - 2 - (d > 0x100) - (d > 0x2000), LEN5)
                toks.append((0, 262 + s, ((r, w),)))
            else:
                s, r, w = slot_of(n - 3 - (d >= 0x2000), LEN3)
                toks.append((0, 271 + s, ((r, w),)))
            s, r, w = slot_of(d - 1, DIST)
            if w >= 4:
                toks.append((1, s, ((r >> 4, w - 4),)))
                toks.append((2, r & 15, ()))
            else:
                toks.append((1, s, ((r, w),)))
            old = [d] + old[:3]
        elif kind == "short":            # RAR 3 only
            d, n = op[1], 2
            s, r, w = slot_of(d - 1, SHORT3)
            toks.append((0, 263 + s, ((r, w),)))
            old = [d] + old[:3]
        elif kind == "old":
            idx, n = op[1:]
            toks.append((0, (258 if v5 else 259) + idx, ()))
            s, r, w = slot_of(n - 2, LEN5 if v5 else LEN3)
            toks.append((3, s, ((r, w),)))
            d = old.pop(idx)
            old.insert(0, d)
        else:                            # repeat the last match
            toks.append((0, 257 if v5 else 258, ()))
            d, n = old[0], last
        last = n
        for _ in range(n):
            out.append(out[-d])
    return toks


def delta_encode(data, ch):
    out = bytearray()
    for c in range(ch):
        prev = 0
        for x in data[c::ch]:
            out.append((prev - x) & 0xFF)
            prev = x
    return bytes(out)


# --------------------------------------------------------------------------
# RAR 1.5 - 4
# --------------------------------------------------------------------------
R3SIG = b"Rar!\x1a\x07\x00"


def r3(typ, flags, body=b"", size=None):
    h = pack("<BHH", typ, flags, 7 + len(body) if size is None else size) + body
    return pack("<H", crc32(h) & 0xFFFF) + h


def r3main(flags=0):
    return r3(0x73, flags, bytes(6))


R3END = r3(0x7B, 0x4000)


def r3file(name, data, usize=None, crc=None, method=0x30, ver=29, flags=0, host=3,
           attr=0o100644, high=None, tail=b"", psize=None, typ=0x74, nlen=None):
    usize = len(data) if usize is None else usize
    crc = crc32(data) if crc is None else crc
    psize = len(data) if psize is None else psize
    body = pack("<IIBIIBBHI", psize, usize, host, crc, 0x5A216000, ver, method,
                len(name) if nlen is None else nlen, attr)
    if high is not None:
        flags |= 0x100
        body += pack("<II", *high)
    return r3(typ, flags | 0x8000, body + name + tail) + data


def lz3(ops):
    out = bytearray()
    toks = lz_tokens(ops, False, out)
    b = Bits()
    b.put(0, 2)                          # LZ block, do not keep the old tables
    emit(b, toks, (299, 60, 17, 28))
    return b.done() + bytes(8), bytes(out)


def vm_num(b, v):
    if v < 16:
        b.put(0, 2)
        b.put(v, 4)
    elif v < 256:
        b.put(1, 2)
        b.put(v, 8)
    elif v < 65536:
        b.put(2, 2)
        b.put(v, 16)
    else:
        b.put(3, 2)
        b.put(v, 32)


def forge_crc(prefix, target):
    rev = {CRCT[i] >> 24: i for i in range(256)}
    c = target ^ 0xFFFFFFFF
    idx = []
    for _ in range(4):
        i = rev[c >> 24]
        idx.append(i)
        c = ((c ^ CRCT[i]) << 8) & 0xFFFFFFFF
    cur = crc32(prefix) ^ 0xFFFFFFFF
    out = bytearray()
    for i in reversed(idx):
        out.append((cur & 0xFF) ^ i)
        cur = (cur >> 8) ^ CRCT[i]
    return prefix + bytes(out)


def vm_code(fingerprint):
    """Byte code that libarchive identifies by length, CRC-32 and XOR byte."""
    length, crc = fingerprint >> 32, fingerprint & 0xFFFFFFFF
    for n in range(1 << 16):
        code = forge_crc(b"\x00\x01" + bytes(length - 10) + pack("<I", n), crc)
        x = 0
        for c in code:
            x ^= c
        if x == 0:
            return code
    raise ValueError("no byte code found")


VM_DELTA, VM_E8 = 0x1D0E06077D, 0x35AD576887


def vm_filter(fingerprint, length, regs=()):
    b = Bits()
    vm_num(b, 0)
    vm_num(b, 0)
    vm_num(b, length)
    b.put((1 << len(regs)) - 1, 7)
    for r in regs:
        vm_num(b, r)
    code = vm_code(fingerprint)
    vm_num(b, len(code))
    for c in code:
        b.put(c, 8)
    p = b.done()
    return ("filter", [(x, 8) for x in bytes([0xB0 | 6, len(p) - 7]) + p])


LZ3_OPS = [b"abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH", ("match", 5, 9), b"xyz",
           ("match", 40, 20), ("short", 3), ("old", 1, 12), ("repeat",), b"end",
           ("match", 20, 70), ("old", 2, 5), b"."]


@seed("rar.valid__lz-matches-and-delta-vm-filter")
def _():
    plain = bytes((i * 3 + (i % 3) * 40) & 0xFF for i in range(60))
    enc = delta_encode(plain, 3)
    p1, o1 = lz3(LZ3_OPS)
    p2, o2 = lz3([vm_filter(VM_DELTA, len(enc), (3,)), enc] + LZ3_OPS)
    o2 = plain + o2[len(enc):]
    return (R3SIG + r3main() + r3file(b"lz.txt", p1, len(o1), crc32(o1), 0x33)
            + r3file(b"delta.bin", p2, len(o2), crc32(o2), 0x35) + R3END)


@seed("rar.valid__ppmd-variant-h")
def _():
    n = 400
    data = bytes([0x80 | 0x40 | 0x20 | 5, 0, 2]) + bytes(250)
    return (R3SIG + r3main() + r3file(b"ppmd.bin", data, n, crc32(bytes(n)), 0x35)
            + r3file(b"next.txt", SMALL) + R3END)


@seed("rar.valid__unicode-name-exttime-symlink-large")
def _():
    uni = b"hello.txt\0" + b"\x04" + bytes([0b01101100]) + b"\x3f" + b"\xe5\x65" + b"\x02" + b"t"
    ext = (pack("<H", (0xF << 12) | (0x9 << 8) | (0x8 << 4)) + b"\x11\x22\x33"
           + pack("<I", 0x5A216001) + b"\x44" + pack("<I", 0x5A216002))
    return (R3SIG + r3main()
            + r3file(b"CMT", b"stored comment", typ=0x7A)
            + r3file(uni, SMALL, flags=0x200 | 0x1000, tail=ext)
            + r3file("utf8-\u00e9.txt".encode(), SMALL, flags=0x200)
            + r3file(b"dir", b"", flags=0xE0, attr=0o40755)
            + r3file(b"dir/link", b"../hello.txt", attr=0o120777)
            + r3file(b"dir\\win.txt", TEXT, host=2, attr=0x20, high=(0, 0))
            + r3file(b"version.txt;3", SMALL, flags=0x800) + R3END)


@seed("rar.valid__multivolume-stored-split-file")
def _():
    a, b = TEXT[:100], TEXT[100:]
    v1 = (R3SIG + r3main(0x0111) + r3file(b"split.txt", a, len(TEXT), crc32(a), flags=2)
          + r3(0x7B, 0x4001))
    v2 = (R3SIG + r3main(0x0011) + r3file(b"split.txt", b, len(TEXT), crc32(TEXT), flags=1)
          + r3file(b"whole.txt", SMALL) + R3END)
    return v1 + v2


@seed("rar.boundary__e8-filter-minimum-block-length")
def _():
    # Five bytes is the smallest block accepted by the E8 filter.
    block = b"\xe8" + pack("<I", 0x101)
    p, o = lz3([vm_filter(VM_E8, 5), block] + LZ3_OPS)
    o = b"\xe8" + pack("<I", 0x100) + o[5:]
    return (R3SIG + r3main() + r3file(b"e8.bin", p, len(o), crc32(o), 0x33)
            + r3file(b"empty", b"") + R3END)


@seed("rar.boundary__ppmd-maximum-order-64")
def _():
    n = 129
    data = bytes([0x80 | 0x20 | 0x1F, 0]) + bytes(160)
    low = bytes([0x80 | 0x20 | 0x01, 0]) + bytes(60)
    return (R3SIG + r3main() + r3file(b"order64", data, n, crc32(bytes(n)), 0x31)
            + r3file(b"order2", low, 1, crc32(b"\0"), 0x31) + R3END)


@seed("rar.semantic__stored-size-and-crc-mismatch")
def _():
    p, o = lz3(LZ3_OPS)
    return (R3SIG + r3main(0x0008)
            + r3file(b"short.txt", SMALL, usize=len(SMALL) * 4, crc=0x11111111)
            + r3file(b"solid-without-base.txt", p, len(o) - 9, 0x22222222, 0x33, flags=0x10)
            + r3file(b"split-no-volume.txt", SMALL, flags=3) + R3END)


@seed("rar.malformed__name-length-beyond-header")
def _():
    return (R3SIG + r3main() + r3file(b"ok.txt", SMALL) + r3(0x75, 0, b"\x01\x02")
            + r3file(b"bad.txt", SMALL, nlen=0x7FFF, flags=0x1200) + r3(0x74, 0x8000, b"", 3))


@seed("rar.truncated__cut-in-huffman-coded-data")
def _():
    p, o = lz3(LZ3_OPS)
    d = r3file(b"cut.txt", p, len(o), crc32(o), 0x33)
    return R3SIG + r3main() + r3file(b"ok.txt", SMALL) + d[:-(len(p) // 2)]


@seed("rar.oversized__sixty-four-bit-sizes")
def _():
    p, o = lz3(LZ3_OPS)
    return (R3SIG + r3main()
            + r3file(b"huge-lz.bin", p, 0xFFFFFFFF, crc32(o), 0x33, high=(0, 0x7FFF))
            + r3file(b"huge.bin", SMALL, 0xFFFFFFFF, high=(0x7FFFFFFF, 0x7FFFFFFF),
                     psize=0xFFFFFFFF))


# --------------------------------------------------------------------------
# RAR 5
# --------------------------------------------------------------------------
R5SIG = b"Rar!\x1a\x07\x01\x00"


def vint(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        out.append(b | (0x80 if v else 0))
        if not v:
            return bytes(out)


def r5(typ, body, flags=0, extra=b"", data=None, dsize=None, elen=None):
    if extra:
        flags |= 1
    if data is not None:
        flags |= 2
    h = vint(typ) + vint(flags)
    if extra:
        h += vint(len(extra) if elen is None else elen)
    if data is not None:
        h += vint(len(data) if dsize is None else dsize)
    h += body + extra
    h = vint(len(h)) + h
    return pack("<I", crc32(h)) + h + (data or b"")


def r5main(flags=0, vol=None):
    return r5(1, vint(flags) + (vint(vol) if vol is not None else b""))


def r5end(more=0):
    return r5(5, vint(more))


def r5file(name, data, usize=None, crc=None, method=0, dic=0, solid=0, attr=0o100644,
           ff=6, host=1, typ=2, nlen=None, **kw):
    usize = len(data) if usize is None else usize
    crc = crc32(data) if crc is None else crc
    body = vint(ff) + vint(usize) + vint(attr)
    if ff & 2:
        body += pack("<I", 1600000000)
    if ff & 4:
        body += pack("<I", crc)
    body += vint((solid << 6) | (method << 7) | (dic << 10)) + vint(host)
    body += vint(len(name) if nlen is None else nlen) + name
    return r5(typ, body, data=data, **kw)


def xrec(typ, data):
    b = vint(typ) + data
    return vint(len(b)) + b


def r5block(bits, last=True, table=True, size=None):
    data = bits.done()
    size = len(data) if size is None else size
    n = max(1, (size.bit_length() + 7) // 8)
    fl = ((bits.n - 1) & 7) | ((n - 1) << 3) | (0x40 if last else 0) | (0x80 if table else 0)
    sb = size.to_bytes(n, "little")
    ck = 0x5A ^ fl
    for x in sb:
        ck ^= x
    return bytes([fl, ck]) + sb + data


R5SIZES = (306, 64, 16, 44)


def lz5(ops):
    out = bytearray()
    b = Bits()
    emit(b, lz_tokens(ops, True, out), R5SIZES)
    return r5block(b), bytes(out)


def filt5(start, length, typ, ch=None):
    ex = []
    for v in (start, length):
        n = max(1, (v.bit_length() + 7) // 8)
        ex.append((n - 1, 2))
        ex += [(x, 8) for x in v.to_bytes(n, "little")]
    ex.append((typ, 3))
    if ch is not None:
        ex.append((ch - 1, 5))
    return ("filter", ex)


def blake2sp(data):
    root = hashlib.blake2s(fanout=8, depth=2, inner_size=32, node_depth=1, last_node=True)
    for i in range(8):
        leaf = hashlib.blake2s(fanout=8, depth=2, inner_size=32, node_offset=i,
                               node_depth=0, last_node=i == 7)
        for p in range(i * 64, len(data), 512):
            leaf.update(data[p:p + 64])
        root.update(leaf.digest())
    return root.digest()


LZ5_OPS = [b"abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH", ("match", 5, 9), b"xyz",
           ("match", 40, 20), ("old", 1, 12), ("repeat",), b"end",
           ("match", 70, 90), ("old", 2, 5), ("match", 200, 33), b"."]


@seed("rar5.valid__lz-delta-and-e8e9-filters")
def _():
    plain = bytes((i * 5 + (i % 4) * 30) & 0xFF for i in range(64))
    enc = delta_encode(plain, 4)
    e8 = b"CODE\xe8" + pack("<I", 0x100 + 64 + 5) + b"tail padding"
    e8_out = b"CODE\xe8" + pack("<I", 0x100) + b"tail padding"
    p, o = lz5([filt5(0, 64, 0, 4), enc, filt5(0, len(e8), 2), e8] + LZ5_OPS)
    o = plain + e8_out + o[64 + len(e8):]
    return (R5SIG + r5main() + r5file(b"filters.bin", p, len(o), crc32(o), 3)
            + r5file(b"after.txt", SMALL) + r5end())


@seed("rar5.valid__blake2sp-htime-owner-links-version")
def _():
    hsh = xrec(2, vint(0) + blake2sp(TEXT))
    ht = xrec(3, vint(0x1F) + pack("<III", 1600000000, 1600000001, 1600000002)
              + pack("<III", 111, 222, 333))
    win = xrec(3, vint(0x0E) + pack("<QQQ", *[132444736000000000] * 3))
    own = xrec(6, vint(15) + vint(4) + b"user" + vint(5) + b"group" + vint(1000) + vint(100))

    def redir(kind, target, fl=0):
        return xrec(5, vint(kind) + vint(fl) + vint(len(target)) + target)

    return (R5SIG + r5main()
            + r5file(b"meta.txt", TEXT, extra=hsh + ht + own + xrec(4, vint(0) + vint(7)))
            + r5file(b"sym", b"", attr=0o120777, extra=redir(1, b"meta.txt"))
            + r5file(b"hard", b"", extra=redir(4, b"meta.txt"))
            + r5file(b"dir", b"", ff=1, attr=0o40755, extra=own)
            + r5file(b"win.txt", SMALL, host=0, attr=0x21, ff=4, extra=win)
            + r5end())


@seed("rar5.valid__solid-files-reused-tables-service-block")
def _():
    out = bytearray()
    ops1 = LZ5_OPS
    t1 = lz_tokens(ops1, True, out)
    b1 = Bits()
    tables = emit(b1, t1, R5SIZES)
    b2 = Bits()
    emit(b2, lz_tokens([b"abcxyz", b"end."], True, out), R5SIZES, tables)
    first = r5block(b1, last=False) + r5block(b2, last=True, table=False)
    o1 = bytes(out)
    p2, o2 = lz5(LZ5_OPS + [b"second solid member"])
    return (R5SIG + r5main(4) + r5file(b"CMT", b"archive comment\0", typ=3, ff=0)
            + r5file(b"solid1.txt", first, len(o1), crc32(o1), 3)
            + r5file(b"solid2.txt", p2, len(o2), crc32(o2), 3, solid=1) + r5end())


@seed("rar5.valid__multivolume-stored-split-file")
def _():
    a, b = TEXT[:130], TEXT[130:]
    return (R5SIG + r5main(1) + r5file(b"split.txt", a, len(TEXT), crc32(a), flags=0x10)
            + r5end(1)
            + R5SIG + r5main(3, 1) + r5file(b"split.txt", b, len(TEXT), crc32(TEXT), flags=0x08)
            + r5file(b"whole.txt", SMALL) + r5end())


@seed("rar5.boundary__name-length-8191-and-empty-file")
def _():
    name = b"/".join([b"d" * 63] * 128)[:8191]
    return (R5SIG + r5main() + r5file(b"e", b"") + r5file(name, b"x") + r5end())


@seed("rar5.boundary__minimum-filter-maximum-channels-64m-window")
def _():
    plain = bytes(range(32))
    enc = delta_encode(plain, 32)
    p, o = lz5([filt5(0, 4, 3), b"\x01\x02\x03\x04", filt5(0, 32, 0, 32), enc] + LZ5_OPS)
    o = o[:4] + plain + o[36:]
    return (R5SIG + r5main() + r5file(b"limits.bin", p, len(o), crc32(o), 5, dic=9) + r5end())


@seed("rar5.semantic__contradictory-sizes-and-hashes")
def _():
    p, o = lz5(LZ5_OPS)
    return (R5SIG + r5main()
            + r5file(b"stored.txt", SMALL, usize=5, crc=1, extra=xrec(2, vint(0) + bytes(32)))
            + r5file(b"lz.txt", p, len(o) // 2, 2, 3)
            + r5file(b"dir-with-data", SMALL, ff=1, attr=0o40755)
            + r5file(b"solid-in-nonsolid.txt", p, len(o), crc32(o), 3, solid=1) + r5end())


@seed("rar5.malformed__huffman-repeat-without-previous-length")
def _():
    b = Bits()
    for s in range(20):
        b.put(1 if s in (16, 19) else 0, 4)
    b.put(0, 1)                          # symbol 16 at index 0: nothing to repeat
    b.put(5, 3)
    for _i in range(40):
        b.put(0xFF, 8)
    bad = xrec(6, vint(3) + vint(200) + b"user")
    return (R5SIG + r5main() + r5file(b"owner.txt", SMALL, extra=bad)
            + r5file(b"table.bin", r5block(b), 100, 0, 3) + r5end())


@seed("rar5.truncated__cut-inside-compressed-block")
def _():
    p, o = lz5(LZ5_OPS)
    f = r5file(b"cut.txt", p, len(o), crc32(o), 3)
    return R5SIG + r5main() + r5file(b"ok.txt", SMALL) + f[:-(len(p) // 2)]


@seed("rar5.oversized__huge-unpacked-size-and-block-size")
def _():
    b = Bits()
    out = bytearray()
    emit(b, lz_tokens(LZ5_OPS, True, out), R5SIZES)
    blk = r5block(b, size=0xFFFFFF)
    return (R5SIG + r5main()
            + r5file(b"stored.bin", SMALL, usize=1 << 60)
            + r5file(b"lz.bin", blk, 1 << 50, 0, 3, dsize=1 << 40))


# --------------------------------------------------------------------------
# xar
# --------------------------------------------------------------------------
ENC = {"none": ("application/octet-stream", lambda b: b),
       "gzip": ("application/x-gzip", lambda b: zlib.compress(b, 9)),
       "bzip2": ("application/x-bzip2", bz2.compress),
       "lzma": ("application/x-lzma", lambda b: lzma.compress(b, format=lzma.FORMAT_ALONE)),
       "xz": ("application/x-xz", lambda b: lzma.compress(b, format=lzma.FORMAT_XZ))}
ALG = {0: ("none", 0), 1: ("sha1", 20), 2: ("md5", 16)}


class Xar:
    def __init__(self, alg=1):
        self.alg = alg
        self.style, self.hlen = ALG[alg]
        self.heap = b""

    def data(self, raw, enc="gzip", tag="data", tail="", **ov):
        mime, fn = ENC[enc]
        blob = fn(raw)
        v = dict(length=len(blob), offset=self.hlen + len(self.heap), size=len(raw))
        self.heap += blob
        ck = ""
        if self.alg:
            ck = ('<archived-checksum style="%s">%s</archived-checksum>'
                  '<extracted-checksum style="%s">%s</extracted-checksum>') % (
                self.style, hashlib.new(self.style, blob).hexdigest(),
                self.style, ov.pop("xsum", hashlib.new(self.style, raw).hexdigest()))
        v.update(ov)
        attr = ' id="0"' if tag == "ea" else ""
        return ('<%s%s><length>%d</length><offset>%d</offset><size>%d</size>'
                '<encoding style="%s"/>%s%s</%s>') % (
            tag, attr, v["length"], v["offset"], v["size"], mime, ck, tail, tag)

    def build(self, files, toc=None, usize=None, digest=None):
        ck = ""
        if self.alg:
            ck = '<checksum style="%s"><offset>0</offset><size>%d</size></checksum>' % (
                self.style, self.hlen)
        if toc is None:
            toc = ('<?xml version="1.0" encoding="UTF-8"?>\n<xar><toc>'
                   '<creation-time>2020-01-01T00:00:00</creation-time>' + ck + files
                   + '</toc></xar>\n')
        raw = toc.encode()
        z = zlib.compress(raw, 9)
        if digest is None:
            digest = hashlib.new(self.style, z).digest() if self.alg else b""
        hdr = b"xar!" + pack(">HHQQI", 28, 1, len(z), len(raw) if usize is None else usize,
                             self.alg)
        return hdr + z + digest + self.heap


def xfile(fid, name, inner="", typ="<type>file</type>", mode="0644", enctype=""):
    return ('<file id="%s"><name%s>%s</name>%s<mode>%s</mode><uid>1000</uid><user>user</user>'
            '<gid>100</gid><group>group</group><mtime>2020-01-02T03:04:05Z</mtime>'
            '<atime>2020-01-02T03:04:06Z</atime><ctime>2020-01-02T03:04:07Z</ctime>%s</file>'
            ) % (fid, enctype, name, typ, mode, inner)


XDIR = "<type>directory</type>"


@seed("xar.valid__sha1-gzip-nested-directories-base64-name")
def _():
    x = Xar(1)
    b64 = base64.b64encode("na\u00efve.txt".encode()).decode()
    inner = (xfile(2, "a.txt", x.data(TEXT))
             + xfile(3, b64, x.data(SMALL), enctype=' enctype="base64"')
             + xfile(4, "sub", xfile(5, "deep.txt", x.data(b"deep")), XDIR, "0755"))
    return x.build(xfile(1, "dir", inner, XDIR, "0755"))


@seed("xar.valid__md5-bzip2-lzma-xz-encodings")
def _():
    x = Xar(2)
    return x.build("".join(xfile(i + 1, e + ".txt", x.data(TEXT, e))
                           for i, e in enumerate(("bzip2", "lzma", "xz", "none"))))


@seed("xar.valid__xattrs-flags-acl-links-devices")
def _():
    x = Xar(1)
    ea = x.data(b"attribute value", "gzip", "ea",
                "<fstype>ext3</fstype><name>user.comment</name>")
    ext = ("<flags><UserNoDump/><UserImmutable/></flags><ext2><NoDump/><Immutable/></ext2>"
           "<acl><access>user::rw-,group::r--,other::r--</access></acl>")
    dev = "<device><major>8</major><minor>1</minor></device>"
    return x.build(
        xfile(1, "orig", x.data(SMALL) + ea + ext, '<type link="original">hardlink</type>')
        + xfile(2, "hard", "", '<type link="1">hardlink</type>')
        + xfile(3, "sym", '<link type="file">orig</link>', "<type>symlink</type>", "0777")
        + xfile(4, "chr", dev, "<type>character special</type>")
        + xfile(5, "blk", dev, "<type>block special</type>")
        + xfile(6, "pipe", "", "<type>fifo</type>")
        + xfile(7, "sock", "", "<type>socket</type>"))


@seed("xar.valid__no-checksum-heap-order-reversed")
def _():
    x = Xar(0)
    parts = [xfile(i, "f%d" % i, x.data(b"member %d " % i * 5, "none" if i % 2 else "gzip"))
             for i in range(1, 6)]
    return x.build("<!-- order differs from the heap -->" + "".join(reversed(parts)))


@seed("xar.boundary__zero-length-data-and-maximum-ids")
def _():
    x = Xar(1)
    top = str((1 << 64) - 1)
    e = x.data(b"", "none")
    one = x.data(b"1", "gzip")
    f = xfile(0, "empty", e, mode="07777") + xfile(top, "one", one, mode="0")
    f = f.replace("<uid>1000</uid>", "<uid>%d</uid>" % ((1 << 63) - 1), 1)
    return x.build(f + xfile(1, "no-data"))


@seed("xar.boundary__date-and-number-limits")
def _():
    x = Xar(2)
    f = xfile(1, "n" * 255, x.data(b"ab", "bzip2"))
    f = f.replace("2020-01-02T03:04:05Z", "1970-01-01T00:00:00Z")
    f = f.replace("2020-01-02T03:04:06Z", "9999-12-31T23:59:60Z")
    f = f.replace("2020-01-02T03:04:07Z", "0000-00-00T00:00:00Z")
    f = f.replace("<gid>100</gid>", "<gid>9223372036854775808</gid>")
    return x.build(f + xfile(2, "", x.data(SMALL, "none")))


@seed("xar.semantic__checksum-and-length-mismatch")
def _():
    x = Xar(1)
    f = (xfile(1, "badsum", x.data(TEXT, xsum="00" * 20))
         + xfile(2, "short-length", x.data(TEXT, length=10))
         + xfile(3, "wrong-size", x.data(TEXT, "bzip2", size=7))
         + xfile(4, "overlap", x.data(SMALL, "none", offset=20))
         + xfile(5, "dangling", "", '<type link="99">hardlink</type>'))
    return x.build(f, digest=b"\xaa" * 20)


@seed("xar.malformed__unbalanced-toc-xml")
def _():
    x = Xar(1)
    d = x.data(SMALL)
    toc = ('<?xml version="1.0"?><xar><toc><checksum style="sha1"><offset>zero</offset>'
           '<size>-20</size></checksum><unknown><file></unknown>'
           '<file id="x"><name enctype="base64">@@@=</name><type>nonsense</type>'
           '<mode>99x</mode><mtime>not-a-date</mtime>' + d + '</file><file id="2"><name>b'
           '</toc></xar>')
    return x.build("", toc=toc)


@seed("xar.truncated__heap-cut-in-second-file")
def _():
    x = Xar(1)
    f = xfile(1, "whole", x.data(SMALL)) + xfile(2, "cut", x.data(bytes(range(256)), "xz"))
    d = x.build(f)
    return d[:-150]


@seed("xar.oversized__huge-file-lengths")
def _():
    x = Xar(1)
    big = (1 << 62) - 1
    f = (xfile(1, "huge-gzip", x.data(TEXT, "gzip", size=big, length=big))
         + xfile(2, "huge-offset", x.data(SMALL, "none", offset=1 << 61, size=big, length=big)))
    return x.build(f)


# --------------------------------------------------------------------------
# ISO 9660
# --------------------------------------------------------------------------
SEC = 2048
ISODATE = bytes([120, 1, 2, 3, 4, 5, 0])


def b16(v):
    return pack("<H", v) + pack(">H", v)


def b32(v):
    return pack("<I", v) + pack(">I", v)


def rec(name, lba, size, flags=0, su=b"", both=None, length=None):
    body = (b32(lba) + (both or b32(size)) + ISODATE + bytes([flags, 0, 0]) + b16(1)
            + bytes([len(name)]) + name)
    if len(name) % 2 == 0:
        body += b"\0"
    body += su
    if len(body) % 2:
        body += b"\0"
    n = len(body) + 2
    if n > 255:
        raise ValueError("directory record too long")
    return bytes([n if length is None else length, 0]) + body


def directory(lba, parent, recs, su=b"", psu=b"", size=SEC):
    return (rec(b"\0", lba, size, 2, su) + rec(b"\1", parent, SEC, 2, psu) + b"".join(recs))


def volume(typ, root, vol, root_size=SEC, esc=b""):
    s = bytearray(SEC)
    s[0:7] = bytes([typ]) + b"CD001\x01"
    if esc:
        s[8:40] = "SYSTEM".ljust(16).encode("utf-16-be")
        s[40:72] = "JOLIET".ljust(16).encode("utf-16-be")
        s[88:88 + len(esc)] = esc
    else:
        s[8:40] = b"LINUX".ljust(32)
        s[40:72] = b"SEEDVOL".ljust(32)
    s[80:88] = b32(vol)
    s[120:132] = b16(1) + b16(1) + b16(SEC)
    s[132:140] = b32(10)
    s[140:144] = pack("<I", 19)
    s[148:152] = pack(">I", 20)
    s[156:190] = rec(b"\0", root, root_size, 2)
    s[190:813] = b" " * 623
    for o in (813, 830, 847, 864):
        s[o:o + 17] = b"2020010203040500\0"
    s[881] = 1
    return bytes(s)


TERM = b"\xffCD001\x01"


def iso(sectors, total=26, vol=None, root_size=SEC, vds=None):
    img = bytearray(total * SEC)
    base = {16: volume(1, 21, vol or total, root_size), 17: TERM,
            19: b"\x01\x00" + pack("<IH", 21, 1) + b"\0\0",
            20: b"\x01\x00" + pack(">IH", 21, 1) + b"\0\0"}
    base.update(vds or {})
    base.update(sectors)
    for lba, d in base.items():
        if (lba * SEC + len(d)) > len(img):
            raise ValueError("sector outside image")
        img[lba * SEC:lba * SEC + len(d)] = d
    return bytes(img)


def su(sig, data, ln=None):
    return sig + bytes([4 + len(data) if ln is None else ln, 1]) + data


def px(mode, ino=1, nlink=1):
    return su(b"PX", b32(mode) + b32(nlink) + b32(1000) + b32(100) + b32(ino))


def nm(name, flags=0):
    return su(b"NM", bytes([flags]) + name)


def ce(lba, off, size):
    return su(b"CE", b32(lba) + b32(off) + b32(size))


SP = su(b"SP", b"\xbe\xef\x00")
TF = su(b"TF", b"\x0e" + ISODATE * 3)
ER = su(b"ER", bytes([10, 10, 10, 1]) + b"RRIP_1991A" + b"ROCK RIDGE" + b"SEE SPEC  ")
DIRM, REG = 0o40755, 0o100644


def zisofs(data, blocks=None, usize=None, log=15):
    bs = 1 << log
    if blocks is None:
        blocks = [zlib.compress(data[i:i + bs], 9) for i in range(0, len(data), bs)]
    out = (b"\x37\xe4\x53\x96\xc9\xdb\xd6\x07"
           + pack("<IBBH", len(data) if usize is None else usize, 4, log, 0))
    pos = 16 + 4 * (len(blocks) + 1)
    ptr = [pos]
    for b in blocks:
        pos += len(b)
        ptr.append(pos)
    return out + b"".join(pack("<I", p) for p in ptr) + b"".join(blocks)


def zf(usize, log=15, words=4, alg=b"pz"):
    return su(b"ZF", alg + bytes([words, log]) + b32(usize))


@seed("iso9660.valid__rock-ridge-continuation-symlink-device")
def _():
    tail = nm(b"-continued-name.txt") + TF
    sl = su(b"SL", b"\x00" + b"\x04\x00" + b"\x00\x03sub" + b"\x00\x05a.txt")
    root = directory(21, 21, [
        rec(b"LONG.TXT;1", 24, len(TEXT), 0,
            su(b"RR", b"\x89") + px(REG, 2) + nm(b"a-long", 1) + ce(23, 256, len(tail))),
        rec(b"LINK.;1", 0, 0, 0, px(0o120777, 3) + nm(b"link") + sl),
        rec(b"NULL.;1", 0, 0, 0, px(0o20666, 4) + nm(b"null") + su(b"PN", b32(1) + b32(3))),
        rec(b"SUB", 22, SEC, 2, px(DIRM, 5, 2) + nm(b"sub") + TF),
    ], SP + px(DIRM, 1, 3) + ce(23, 0, len(ER)), px(DIRM, 1, 3))
    sub = directory(22, 21, [rec(b"A.TXT;1", 25, len(SMALL), 0,
                                 px(REG, 6, 2) + nm(b"a.txt")),
                             rec(b"B.TXT;1", 25, len(SMALL), 0,
                                 px(REG, 6, 2) + nm(b"b.txt"))], px(DIRM, 5, 2), px(DIRM, 1, 3))
    return iso({21: root, 22: sub, 23: ER.ljust(256, b"\0") + tail, 24: TEXT, 25: SMALL})


@seed("iso9660.valid__joliet-names-and-el-torito-boot")
def _():
    u = lambda s: s.encode("utf-16-be")
    boot = b"\0CD001\x01" + b"EL TORITO SPECIFICATION".ljust(64, b"\0") + pack("<I", 25)
    cat = bytearray(b"\x01\0\0\0" + bytes(24) + b"\0\0\x55\xaa")
    cat[28:30] = pack("<H", -0xAA55 - 1 + 0x10000 & 0xFFFF)
    cat += b"\x88\0\0\0\0\0" + pack("<HI", 1, 24) + bytes(20)
    root = directory(21, 21, [rec(b"README.TXT;1", 24, len(TEXT))])
    jroot = directory(22, 22, [rec(u("Readme \u65e5\u672c.txt;1"), 24, len(TEXT)),
                               rec(u("Folder"), 23, SEC, 2)])
    jsub = directory(23, 22, [rec(u("Inner file.txt"), 24, 20)])
    return iso({21: root, 22: jroot, 23: jsub, 24: TEXT, 25: bytes(cat)},
               vds={16: volume(1, 21, 27), 17: boot, 18: volume(2, 22, 27, esc=b"%/E"),
                    19: TERM}, total=27)


@seed("iso9660.valid__zisofs-compressed-file")
def _():
    raw = TEXT * 8
    z = zisofs(raw)
    root = directory(21, 21, [
        rec(b"Z.TXT;1", 24, len(z), 0, px(REG, 2) + nm(b"z.txt") + zf(len(raw))),
        rec(b"P.TXT;1", 25, len(SMALL), 0, px(REG, 3) + nm(b"plain.txt"))],
        SP + px(DIRM, 1, 2), px(DIRM, 1, 2))
    return iso({21: root, 24: z, 25: SMALL})


@seed("iso9660.valid__rock-ridge-relocated-directory")
def _():
    root = directory(21, 21, [
        rec(b"DEEP", 24, 0, 0, px(DIRM, 4, 2) + nm(b"deep") + su(b"CL", b32(23))),
        rec(b"RR_MOVED", 22, SEC, 2, px(DIRM, 2, 3) + nm(b"rr_moved") + su(b"RE", b"")),
    ], SP + px(DIRM, 1, 4), px(DIRM, 1, 4))
    moved = directory(22, 21, [
        rec(b"DEEP", 23, SEC, 2, px(DIRM, 4, 2) + nm(b"deep") + su(b"RE", b""))],
        px(DIRM, 2, 3), px(DIRM, 1, 4))
    deep = directory(23, 22, [rec(b"F.TXT;1", 24, len(SMALL), 0, px(REG, 5) + nm(b"f.txt"))],
                     px(DIRM, 4, 2), px(DIRM, 2, 3) + su(b"PL", b32(21)))
    return iso({21: root, 22: moved, 23: deep, 24: SMALL})


@seed("iso9660.boundary__full-directory-sector-and-multi-extent")
def _():
    # 2 * 34 + 45 * 44 = 2048: the last record ends exactly at the sector end.
    first = directory(21, 21, [rec(b"A%03d.TXT;1" % i, 0, 0) for i in range(45)], size=2 * SEC)
    if len(first) != SEC:
        raise ValueError("directory sector is not full")
    second = (rec(b"MULTI.BIN;1", 24, SEC, 0x80) + rec(b"MULTI.BIN;1", 25, SEC, 0x80)
              + rec(b"MULTI.BIN;1", 26, 1))
    return iso({21: first + second, 24: b"a" * SEC, 25: b"b" * SEC, 26: b"c"},
               total=27, root_size=2 * SEC)


@seed("iso9660.boundary__zisofs-block-size-edges")
def _():
    full = zisofs(b"x" * 32768)
    plus = zisofs(b"y" * 32769)
    hole = zisofs(b"", [b"", zlib.compress(b"z")], 32769)
    none = zisofs(b"", [], 0)
    items = [(b"FULL.;1", full, 32768), (b"PLUS.;1", plus, 32769),
             (b"HOLE.;1", hole, 32769), (b"NONE.;1", none, 0)]
    recs = [rec(n, 23 + i, len(d), 0, px(REG, i + 2) + zf(u))
            for i, (n, d, u) in enumerate(items)]
    secs = {23 + i: d for i, (_n, d, _u) in enumerate(items)}
    secs[21] = directory(21, 21, recs, SP + px(DIRM), px(DIRM))
    return iso(secs, total=27)


@seed("iso9660.semantic__directory-loop-and-endian-mismatch")
def _():
    root = directory(21, 21, [
        rec(b"LOOP", 21, SEC, 2, px(DIRM, 2) + nm(b"loop")),
        rec(b"ENDIAN.;1", 24, 0, 0, px(REG, 3),
            both=pack("<I", len(SMALL)) + pack(">I", 99999)),
        rec(b"MODE.;1", 24, len(SMALL), 0, px(DIRM, 4) + nm(b"file-as-dir")),
        rec(b"SUB", 22, SEC, 2, px(REG, 5) + nm(b"dir-as-file")),
        rec(b"ZFAKE.;1", 24, len(SMALL), 0, px(REG, 6) + zf(5000))],
        SP + px(DIRM), px(DIRM))
    sub = directory(22, 22, [rec(b"UP", 21, SEC, 2, px(DIRM, 7))], px(DIRM), px(DIRM))
    return iso({21: root, 22: sub, 24: SMALL})


@seed("iso9660.malformed__illegal-susp-entry-lengths")
def _():
    root = directory(21, 21, [
        rec(b"PX.;1", 24, 5, 0, su(b"PX", b32(REG), 8) + su(b"NM", b"\x00abc", 3)),
        rec(b"SL.;1", 24, 5, 0, px(0o120777, 2) + su(b"SL", b"\x00\x00\xf0ab")),
        rec(b"ZF.;1", 24, 5, 0, px(REG, 3) + zf(77, 40, 0, b"xx")),
        rec(b"TF.;1", 24, 5, 0, su(b"TF", b"\xff" + ISODATE) + su(b"NM", b"\x06x")),
        rec(b"CE.;1", 24, 5, 0, ce(21, 4000, 10) + su(b"CL", b"\x01")),
        rec(b"SHORT.;1", 24, 5, 0, b"", length=34)],
        SP + px(DIRM), px(DIRM))
    return iso({21: root, 24: SMALL})


@seed("iso9660.truncated__cut-inside-file-extent")
def _():
    body = (TEXT * 20)[:5000]
    root = directory(21, 21, [
        rec(b"A.TXT;1", 23, len(SMALL), 0, px(REG, 2) + nm(b"whole.txt")),
        rec(b"B.TXT;1", 24, len(body), 0, px(REG, 3) + nm(b"cut.txt"))],
        SP + px(DIRM), px(DIRM))
    return iso({21: root, 23: SMALL, 24: body}, total=27)[:24 * SEC + 1500]


@seed("iso9660.oversized__huge-extents-and-zisofs-size")
def _():
    z = zisofs(TEXT, usize=0xFFFFFFFF)
    root = directory(21, 21, [
        rec(b"ZBIG.;1", 23, len(z), 0, px(REG, 2) + nm(b"zbig") + zf(0xFFFFFFFF)),
        rec(b"BIG.;1", 24, 0xFFFFF000, 0, px(REG, 3) + nm(b"big")),
        rec(b"FAR.;1", 0x7FFFFF00, 0x10000, 0, px(REG, 4) + nm(b"far")),
        rec(b"DIR", 25, 0x00400000, 2, px(DIRM, 5) + nm(b"bigdir"))],
        SP + px(DIRM), px(DIRM))
    sub = directory(25, 21, [rec(b"X.;1", 24, 10, 0, px(REG, 6))], px(DIRM), px(DIRM))
    return iso({21: root, 23: z, 24: SMALL, 25: sub}, vol=0x7FFFFFFF)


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
                raise ValueError("seed too large: %d bytes" % len(data))
            with open(os.path.join(sys.argv[1], name), "wb") as fh:
                fh.write(data)
            written += 1
        except Exception as exc:
            print("%s: %s: %s" % (name, type(exc).__name__, exc), file=sys.stderr)
    print("wrote %d of %d seeds" % (written, len(SEEDS)))
    return 0 if written else 1


if __name__ == "__main__":
    sys.exit(main())
```