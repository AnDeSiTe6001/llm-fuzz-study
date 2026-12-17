```python
import bz2
import hashlib
import hmac
import lzma
import os
import sys
import zlib
from struct import pack, unpack_from

SEEDS = []


def seed(name):
    def deco(fn):
        SEEDS.append((name, fn))
        return fn
    return deco


TEXT = b"The quick brown fox jumps over the lazy dog.\n" * 4
X86 = (b"\x55\x8b\xec\xe8\x10\x00\x00\x00\x90\xe9\x20\x01\x00\x00\xc3\x90"
       b"\xe8\xf0\xff\xff\xff\x5d\xc3\x90") * 4
crc32 = zlib.crc32


def raw_deflate(d):
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(d) + c.flush()


def lzma_alone(d):
    return lzma.compress(d, lzma.FORMAT_ALONE,
                         filters=[{"id": lzma.FILTER_LZMA1, "dict_size": 65536}])


def xz(d):
    return lzma.compress(d, lzma.FORMAT_XZ, check=lzma.CHECK_CRC32,
                         filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 65536}])


def lzma_raw(d, *pre, v2=False, dict_size=65536):
    fid = lzma.FILTER_LZMA2 if v2 else lzma.FILTER_LZMA1
    return lzma.compress(d, lzma.FORMAT_RAW,
                         filters=list(pre) + [{"id": fid, "dict_size": dict_size}])


# ---------------------------------------------------------------- crypto

def make_sbox():
    s = [0] * 256
    p = q = 1
    while True:
        p = (p ^ (p << 1) ^ (0x11B if p & 0x80 else 0)) & 255
        q = (q ^ (q << 1)) & 255
        q = (q ^ (q << 2)) & 255
        q = (q ^ (q << 4)) & 255
        if q & 0x80:
            q ^= 0x09
        x = q
        for r in range(1, 5):
            x ^= ((q << r) | (q >> (8 - r))) & 255
        s[p] = x ^ 0x63
        if p == 1:
            break
    s[0] = 0x63
    return s


SBOX = make_sbox()


def xtime(a):
    return ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 255


def aes128(key, block):
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    rcon = 1
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = xtime(rcon)
        w.append([a ^ b for a, b in zip(w[i - 4], t)])
    rk = [sum(w[i:i + 4], []) for i in range(0, 44, 4)]
    s = [a ^ b for a, b in zip(block, rk[0])]
    for rnd in range(1, 11):
        s = [SBOX[b] for b in s]
        s = [s[r + 4 * ((c + r) % 4)] for c in range(4) for r in range(4)]
        if rnd < 10:
            o = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                t = a[0] ^ a[1] ^ a[2] ^ a[3]
                o += [a[i] ^ t ^ xtime(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
            s = o
        s = [a ^ b for a, b in zip(s, rk[rnd])]
    return bytes(s)


def winzip_aes(d, password=b"secret"):
    salt = b"saltsalt"
    k = hashlib.pbkdf2_hmac("sha1", password, salt, 1000, 34)
    out = bytearray()
    for i in range(0, len(d), 16):
        ks = aes128(k[:16], (i // 16 + 1).to_bytes(16, "little"))
        out += bytes(a ^ b for a, b in zip(d[i:i + 16], ks))
    mac = hmac.new(k[16:32], bytes(out), "sha1").digest()[:10]
    return salt + k[32:34] + bytes(out) + mac


def crc_step(c, b):
    c ^= b
    for _ in range(8):
        c = (c >> 1) ^ (0xEDB88320 if c & 1 else 0)
    return c


def zipcrypto(d, check, password=b"secret"):
    k = [0x12345678, 0x23456789, 0x34567890]

    def upd(b):
        k[0] = crc_step((k[0] ^ b) & 255, 0) ^ (k[0] >> 8)
        k[1] = ((k[1] + (k[0] & 255)) * 134775813 + 1) & 0xFFFFFFFF
        k[2] = crc_step((k[2] ^ (k[1] >> 24)) & 255, 0) ^ (k[2] >> 8)

    for b in password:
        upd(b)
    out = bytearray()
    for b in b"0123456789a" + bytes([check]) + d:
        t = (k[2] | 2) & 0xFFFF
        out.append(b ^ (((t * (t ^ 1)) >> 8) & 255))
        upd(b)
    return bytes(out)


# ---------------------------------------------------------------- ZIP

DOS = pack("<HH", 0x6000, 0x58A1)


def zcomp(method, d):
    if method == 8:
        return raw_deflate(d)
    if method == 12:
        return bz2.compress(d)
    if method == 14:
        a = lzma_alone(d)
        return b"\x09\x14\x05\x00" + a[:5] + a[13:]
    if method == 95:
        return xz(d)
    return d


def zent(name, data=b"", method=0, **ov):
    comp = ov.pop("comp", None)
    if comp is None:
        comp = zcomp(method, data)
    e = dict(name=name, method=method, flags=0, extra=b"", cextra=b"",
             mode=0o100644, comp=comp, crc=crc32(data), csize=len(comp),
             usize=len(data), ver=20, comment=b"", dd64=False, csig=b"PK\1\2")
    e.update(ov)
    return e


def zextra(tag, d):
    return pack("<HH", tag, len(d)) + d


def zlocal(e):
    dd = e["flags"] & 8
    sizes = (0, 0, 0) if dd else (e["crc"], e.get("lcsize", e["csize"]),
                                  e.get("lusize", e["usize"]))
    name = e.get("lname", e["name"])
    h = (b"PK\3\4" + pack("<HHH", e["ver"], e["flags"], e.get("lmethod", e["method"]))
         + DOS + pack("<III", *sizes) + pack("<HH", len(name), len(e["extra"]))
         + name + e["extra"] + e["comp"])
    if dd:
        h += b"PK\7\x08" + pack("<IQQ" if e["dd64"] else "<III",
                                e["crc"], e["csize"], e["usize"])
    return h


def zcentral(e, off):
    return (e["csig"] + pack("<HHHH", 0x031E, e["ver"], e["flags"], e["method"]) + DOS
            + pack("<III", e["crc"], e.get("ccsize", e["csize"]), e.get("cusize", e["usize"]))
            + pack("<HHHHHII", len(e["name"]), len(e["cextra"]), len(e["comment"]), 0, 0,
                   e["mode"] << 16, e.get("coff", off))
            + e["name"] + e["cextra"] + e["comment"])


def zipfile(entries, z64=False, comment=b"", count=None, prefix=b""):
    out = bytearray(prefix)
    offs = []
    for e in entries:
        offs.append(len(out))
        out += zlocal(e)
    cd = b"".join(zcentral(e, o) for e, o in zip(entries, offs))
    cdo = len(out)
    out += cd
    n = len(entries) if count is None else count
    if z64:
        e64 = len(out)
        out += b"PK\6\6" + pack("<QHHIIQQQQ", 44, 45, 45, 0, 0, n, n, len(cd), cdo)
        out += b"PK\6\7" + pack("<IQI", 0, e64, 1)
        out += b"PK\5\6" + pack("<HHHHIIH", 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF,
                                0xFFFFFFFF, len(comment))
    else:
        out += b"PK\5\6" + pack("<HHHHIIH", 0, 0, n, n, len(cd), cdo, len(comment))
    return bytes(out) + comment


@seed("zip.valid__unix-extras-symlink-dir-descriptor")
def _():
    ut = zextra(0x5455, b"\x07" + pack("<III", 1700000000, 1700000001, 1700000002))
    ux = zextra(0x7875, b"\x01\x04" + pack("<I", 1000) + b"\x04" + pack("<I", 1000))
    uni = "h\u00e9llo.txt".encode()
    up = zextra(0x7075, b"\x01" + pack("<I", crc32(b"hello.txt")) + uni)
    cut = zextra(0x5455, b"\x07" + pack("<I", 1700000000))
    return zipfile([
        zent(b"dir/", mode=0o40755, extra=ut + ux, cextra=cut + ux),
        zent(b"hello.txt", TEXT, 8, flags=8, extra=ut + ux + up, cextra=cut + ux + up),
        zent(b"dir/link", b"../hello.txt", mode=0o120777, cextra=ux),
        zent("\u65e5\u672c.txt".encode(), b"stored", flags=0x800, comment=b"entry comment"),
    ], comment=b"archive comment")


@seed("zip.valid__bzip2-lzma-xz-methods")
def _():
    return zipfile([
        zent(b"a.bz2m", TEXT, 12, ver=46),
        zent(b"b.lzma", TEXT, 14, ver=63, flags=2),
        zent(b"c.xzm", TEXT, 95, ver=63),
    ])


@seed("zip.valid__winzip-aes-and-zipcrypto")
def _():
    x = zextra(0x9901, pack("<H", 2) + b"AE" + b"\x01" + pack("<H", 8))
    return zipfile([
        zent(b"aes.txt", TEXT, 99, comp=winzip_aes(raw_deflate(TEXT)), flags=1,
             crc=0, extra=x, cextra=x, ver=51),
        zent(b"trad.txt", TEXT, 8, comp=zipcrypto(raw_deflate(TEXT), crc32(TEXT) >> 24),
             flags=1),
    ])


@seed("zip.valid__streaming-only-libarchive-extra")
def _():
    def xl(mode):
        return zextra(0x6C78, b"\x07" + pack("<HHI", 0x031E, 0, mode << 16))
    z64 = zextra(1, pack("<QQ", 0, 0))
    return (zlocal(zent(b"d/", extra=xl(0o40755)))
            + zlocal(zent(b"d/s", TEXT, 8, flags=8, extra=xl(0o100755) + z64,
                          dd64=True, ver=45))
            + zlocal(zent(b"d/t", b"stored with descriptor", 0, flags=8,
                          extra=xl(0o100600))))


@seed("zip.boundary__zip64-all-fields-at-ffffffff")
def _():
    comp = raw_deflate(TEXT)
    ex = zextra(1, pack("<QQ", len(TEXT), len(comp)))
    cex = zextra(1, pack("<QQQ", len(TEXT), len(comp), 0))
    m = 0xFFFFFFFF
    return zipfile([
        zent(b"big", TEXT, 8, extra=ex, cextra=cex, lcsize=m, lusize=m,
             ccsize=m, cusize=m, coff=m, ver=45),
        zent(b"e", b""),
    ], z64=True)


@seed("zip.boundary__ppmd8-order-limits")
def _():
    body = bytes(20) + b"\xff" * 8

    def e(name, order):
        return zent(name, bytes(64), 98, comp=pack("<H", order - 1) + body, ver=63)
    return zipfile([e(b"order2", 2), e(b"order16", 16), e(b"order1", 1)])


@seed("zip.semantic__local-central-disagree")
def _():
    badup = zextra(0x7075, b"\x01" + pack("<I", 0x12345678) + b"other-name")
    return zipfile([
        zent(b"central-name", TEXT, 8, lname=b"local", lmethod=0, lusize=7,
             cusize=len(TEXT) + 50, crc=0xDEADBEEF, cextra=badup),
        zent(b"folder/", b"directory with data", mode=0o100644),
        zent(b"same-offset", b"abc", coff=0),
    ])


@seed("zip.malformed__bad-aes-extra-and-deflate")
def _():
    x = zextra(0x9901, pack("<H", 9) + b"XX" + b"\x07" + pack("<H", 8))
    return zipfile([
        zent(b"bad-block", TEXT, 8, comp=b"\x07\xff\xff\x00\x00" * 4),
        zent(b"bad-aes", TEXT, 99, comp=bytes(40), flags=1, extra=x, cextra=x),
        zent(b"bad-extra", b"x", extra=b"\x55\x54\xff\x00\x01", cextra=b"\x01\x00\x03\x00abc"),
    ])


@seed("zip.truncated__xz-entry-cut")
def _():
    e = zent(b"c.xz", TEXT * 3, 95, ver=63)
    return zlocal(zent(b"first", b"complete")) + zlocal(e)[:-len(e["comp"]) // 2]


@seed("zip.oversized__zip64-huge-sizes-and-count")
def _():
    m = 0xFFFFFFFF
    ex = zextra(1, pack("<QQ", 1 << 50, 1 << 49))
    return zipfile([
        zent(b"huge", TEXT, 12, extra=ex, cextra=ex, lcsize=m, lusize=m,
             ccsize=m, cusize=m, ver=46),
    ], z64=True, count=1 << 40)


# ---------------------------------------------------------------- 7-Zip

def num(n):
    for i in range(0, 8):
        if n < 1 << (7 * i + 7):
            first = ((0xFF00 >> i) & 0xFF) | (n >> (8 * i))
            return bytes([first]) + (n & ((1 << (8 * i)) - 1)).to_bytes(i, "little")
    return b"\xff" + n.to_bytes(8, "little")


def num9(n):
    return b"\xff" + n.to_bytes(8, "little")


def coder(cid, props=b"", nin=1, nout=1):
    cx = nin != 1 or nout != 1
    r = bytes([len(cid) | (0x10 if cx else 0) | (0x20 if props else 0)]) + cid
    if cx:
        r += num(nin) + num(nout)
    return r + ((num(len(props)) + props) if props else b"")


LZMA_PROPS = b"\x5d" + pack("<I", 65536)
C_LZMA = coder(b"\x03\x01\x01", LZMA_PROPS)
C_LZMA2 = coder(b"\x21", b"\x08")
C_BZ2 = coder(b"\x04\x02\x02")
C_DEFLATE = coder(b"\x04\x01\x08")
C_COPY = coder(b"\x00")


def folder(coders, sizes, binds=(), packed=()):
    b = num(len(coders)) + b"".join(coders)
    b += b"".join(num(i) + num(o) for i, o in binds)
    b += b"".join(num(p) for p in packed)
    return b, sizes


def streams(packs, folders, subs=None, pos=0, crcs=()):
    o = b"\x06" + num(pos) + num(len(packs)) + b"\x09"
    o += b"".join(num(len(p)) for p in packs) + b"\0"
    o += b"\x07\x0b" + num(len(folders)) + b"\0" + b"".join(f[0] for f in folders)
    o += b"\x0c" + b"".join(num(s) for f in folders for s in f[1])
    if crcs:
        o += b"\x0a\x01" + b"".join(pack("<I", c) for c in crcs)
    o += b"\0"
    if subs is not None:
        o += b"\x08\x0d" + b"".join(num(len(s)) for s in subs)
        sizes = b"".join(num(len(d)) for s in subs for d in s[:-1])
        if sizes:
            o += b"\x09" + sizes
        o += b"\x0a\x01" + b"".join(pack("<I", crc32(d)) for s in subs for d in s) + b"\0"
    return o + b"\0"


def bits(flags):
    o = bytearray((len(flags) + 7) // 8)
    for i, f in enumerate(flags):
        if f:
            o[i // 8] |= 0x80 >> (i % 8)
    return bytes(o)


def files7(items, nf=num, count=None, extra=b""):
    # items: (name, mode, kind) with kind in data / empty / dir
    def prop(t, d):
        return bytes([t]) + nf(len(d)) + d
    o = b"\x05" + nf(len(items) if count is None else count)
    empty = [k != "data" for _, _, k in items]
    if any(empty):
        o += prop(0x0E, bits(empty))
        o += prop(0x0F, bits([k == "empty" for _, _, k in items if k != "data"]))
    o += extra
    o += prop(0x11, b"\0" + b"".join(n.encode("utf-16-le") + b"\0\0" for n, _, _ in items))
    ft = 133444736000000000
    for t in (0x12, 0x13, 0x14):
        o += prop(t, b"\x01\0" + b"".join(pack("<Q", ft + i) for i in range(len(items))))
    o += prop(0x15, b"\x01\0" + b"".join(
        pack("<I", 0x8000 | (m << 16) | (0x10 if k == "dir" else 0x20)) for _, m, k in items))
    return o + b"\0"


def sevenz(packed, header):
    start = pack("<QQI", len(packed), len(header), crc32(header))
    return (b"7z\xbc\xaf\x27\x1c\x00\x04" + pack("<I", crc32(start)) + start
            + packed + header)


def header7(st, fi):
    return b"\x01" + (b"\x04" + st if st else b"") + fi + b"\0"


REG = 0o100644


@seed("7zip.valid__lzma-solid-encoded-header")
def _():
    parts = [TEXT, b"a.txt", b"second file\n" * 3]
    whole = b"".join(parts)
    p = lzma_raw(whole)
    h = header7(streams([p], [folder([C_LZMA], [len(whole)])], [parts]),
                files7([("a.txt", REG, "data"), ("link", 0o120777, "data"),
                        ("d", 0o40755, "dir"), ("d/empty", REG, "empty"),
                        ("d/\u00e9\u65e5.txt", REG, "data")]))
    hp = lzma_raw(h)
    enc = b"\x17" + streams([hp], [folder([C_LZMA], [len(h)])], pos=len(p), crcs=[crc32(h)])
    return sevenz(p + hp, enc)


@seed("7zip.valid__bcj-delta-bzip2-deflate-folders")
def _():
    ramp = bytes((i * 3) & 255 for i in range(256))
    packs = [
        lzma_raw(X86, {"id": lzma.FILTER_X86}),
        lzma_raw(ramp, {"id": lzma.FILTER_DELTA, "dist": 4}, v2=True),
        bz2.compress(TEXT), raw_deflate(TEXT), b"copied bytes"]
    fs = [
        folder([C_LZMA, coder(b"\x03\x03\x01\x03")], [len(X86)] * 2, [(1, 0)]),
        folder([C_LZMA2, coder(b"\x03", b"\x03")], [256] * 2, [(1, 0)]),
        folder([C_BZ2], [len(TEXT)]), folder([C_DEFLATE], [len(TEXT)]),
        folder([C_COPY], [12])]
    subs = [[X86], [ramp], [TEXT], [TEXT], [packs[4]]]
    names = ["x86.bin", "delta.bin", "bz", "deflate", "copy"]
    return sevenz(b"".join(packs), header7(streams(packs, fs, subs),
                  files7([(n, REG, "data") for n in names])))


@seed("7zip.valid__ppmd7-zero-run")
def _():
    # An all-zero range coder stream always selects the first symbol (0).
    d = bytes(300)
    p = bytes(64)
    c = coder(b"\x03\x04\x01", b"\x06" + pack("<I", 1 << 20))
    return sevenz(p, header7(streams([p], [folder([c], [len(d)])], [[d]]),
                             files7([("zeros", REG, "data")])))


@seed("7zip.valid__bcj2-four-coders")
def _():
    main = X86
    side = bytes(4)
    packs = [lzma_raw(main), bytes(32), lzma_raw(side), lzma_raw(side)]
    f = folder([C_LZMA, C_LZMA, C_LZMA, coder(b"\x03\x03\x01\x1b", nin=4)],
               [4, 4, len(main), len(main)],
               [(5, 0), (4, 1), (3, 2)], [2, 6, 1, 0])
    return sevenz(b"".join(packs), header7(streams(packs, [f], [[main]]),
                  files7([("prog.exe", 0o100755, "data")])))


@seed("7zip.boundary__nine-empty-files-long-numbers")
def _():
    items = [("f%d" % i, REG, "empty") for i in range(8)] + [("d", 0o40755, "dir")]
    return sevenz(b"", header7(b"", files7(items, nf=num9, extra=b"\x19\x00\x19\x03\0\0\0")))


@seed("7zip.boundary__zero-substreams-min-dictionary")
def _():
    packs = [lzma_raw(TEXT, v2=True, dict_size=4096), lzma_raw(b"Z", v2=True, dict_size=4096)]
    c = coder(b"\x21", b"\x00")
    return sevenz(b"".join(packs), header7(
        streams(packs, [folder([c], [len(TEXT)]), folder([c], [1])], [[], [b"Z"]]),
        files7([("one-byte", REG, "data")])))


@seed("7zip.semantic__substreams-exceed-folder")
def _():
    p = lzma_raw(TEXT)
    st = streams([p], [folder([C_LZMA], [len(TEXT) - 9])],
                 [[TEXT[:100], b"wrong digest", b"x"]])
    return sevenz(p, header7(st, files7([
        ("a", REG, "data"), ("a", 0o40755, "data"), ("a", 0o120777, "empty"),
        ("b", REG, "data")])))


@seed("7zip.malformed__bind-pair-out-of-range")
def _():
    p = lzma_raw(TEXT)
    f = folder([C_LZMA, coder(b"\x03\x03\x01\x03")], [len(TEXT)] * 2, [(7, 9)])
    return sevenz(p, header7(streams([p], [f], [[TEXT]]), files7([("a", REG, "data")])))


@seed("7zip.truncated__bzip2-stream-cut-header-intact")
def _():
    p = bz2.compress(TEXT * 2)
    p = p[:len(p) * 2 // 3]
    return sevenz(p, header7(streams([p], [folder([C_BZ2], [len(TEXT) * 2])], [[TEXT * 2]]),
                             files7([("cut", REG, "data")])))


@seed("7zip.oversized__terabyte-unpack-size")
def _():
    p = lzma_raw(TEXT, v2=True)
    st = streams([p], [folder([C_LZMA2], [1 << 40])], [[TEXT, TEXT]])
    return sevenz(p, header7(st, files7([("a", REG, "data"), ("b", REG, "data")])))


# ---------------------------------------------------------------- shared RAR LZ coding

class Bits:
    def __init__(self):
        self.s = ""

    def put(self, v, n):
        if n:
            self.s += format(v & ((1 << n) - 1), "0%db" % n)

    def align(self):
        self.s += "0" * (-len(self.s) % 8)

    def data(self):
        s = self.s + "0" * (-len(self.s) % 8)
        return int("1" + s, 2).to_bytes(len(s) // 8 + 1, "big")[1:]


def code_lengths(syms, size, skew=False):
    out = [0] * size
    syms = sorted(set(syms))
    n = max(1, (len(syms) - 1).bit_length())
    for i, s in enumerate(syms):
        out[s] = min(i + 1, 15) if skew else n
    return out


def canonical(lens):
    codes = {}
    c = 0
    for n in range(1, 16):
        for s, x in enumerate(lens):
            if x == n:
                codes[s] = (c, n)
                c += 1
        c <<= 1
    return codes


def put_table(w, lens):
    for _ in range(20):
        w.put(5, 4)
    i = 0
    while i < len(lens):
        v = lens[i]
        j = i
        while j < len(lens) and lens[j] == v:
            j += 1
        run = j - i
        if v:
            w.put(v, 5)
            i += 1
            run = min(run - 1, 10)
            if run >= 3:
                w.put(16, 5)
                w.put(run - 3, 3)
                i += run
        elif run >= 11:
            run = min(run, 138)
            w.put(19, 5)
            w.put(run - 11, 7)
            i += run
        elif run >= 3:
            w.put(18, 5)
            w.put(run - 3, 3)
            i += run
        else:
            w.put(0, 5)
            i += 1


def dist_slot(v):
    if v < 4:
        return v, 0, 0
    b = v.bit_length() - 2
    return 2 * b + 2 + ((v >> b) & 1), v & ((1 << b) - 1), b


def len_slot(v):
    if v < 8:
        return v, 0, 0
    b = v.bit_length() - 3
    return 4 * b + 4 + ((v >> b) & 3), v & ((1 << b) - 1), b


SHORT = [(0, 2), (4, 2), (8, 3), (16, 4), (32, 5), (64, 6), (128, 6), (192, 6)]


def lz_ops(tokens, v5):
    out = []
    for t in tokens:
        if isinstance(t, int):
            out.append((0, t))
        elif t[0] == "m":
            n, d = t[1:]
            if v5:
                n -= (d > 0x100) + (d > 0x2000) + (d > 0x40000)
            else:
                n -= (d >= 0x2000) + (d >= 0x40000)
            s, x, b = len_slot(n - (2 if v5 else 3))
            out += [(0, (262 if v5 else 271) + s), (None, x, b)]
            s, x, b = dist_slot(d - 1)
            out.append((1, s))
            if b >= 4:
                out += [(None, x >> 4, b - 4), (2, x & 15)]
            else:
                out.append((None, x, b))
        elif t[0] == "r":
            out.append((0, 257 if v5 else 258))
        elif t[0] == "c":
            s, x, b = len_slot(t[2] - 2)
            out += [(0, (258 if v5 else 259) + t[1]), (3, s), (None, x, b)]
        elif t[0] == "s":
            v = t[1] - 1
            i = max(k for k in range(8) if SHORT[k][0] <= v)
            out += [(0, 263 + i), (None, v - SHORT[i][0], SHORT[i][1])]
        elif t[0] == "f3":
            flags, code = t[1:]
            n = len(code)
            out.append((0, 257))
            if n <= 6:
                out.append((None, flags | (n - 1), 8))
            elif n < 263:
                out += [(None, flags | 6, 8), (None, n - 7, 8)]
            else:
                out += [(None, flags | 7, 8), (None, n, 16)]
            out += [(None, b, 8) for b in code]
        elif t[0] == "f5":
            start, length, typ, ch = t[1:]
            out.append((0, 256))
            for v in (start, length):
                n = max(1, (v.bit_length() + 7) // 8)
                out.append((None, n - 1, 2))
                out += [(None, b, 8) for b in v.to_bytes(n, "little")]
            out.append((None, typ, 3))
            if typ == 0:
                out.append((None, ch - 1, 5))
        elif t[0] == "raw":
            out += t[1]
    return out


def lz_tables(ops, v5, skew=False):
    sizes = (306, 64, 16, 44) if v5 else (299, 60, 17, 28)
    used = [set(), {0, 1}, {0, 1}, {0, 1}]
    for o in ops:
        if o[0] is not None:
            used[o[0]].add(o[1])
    return [code_lengths(u, n, skew and i == 0)
            for i, (u, n) in enumerate(zip(used, sizes))]


def put_ops(w, ops, codes):
    for o in ops:
        if o[0] is None:
            w.put(o[1], o[2])
        else:
            w.put(*codes[o[0]][o[1]])


def lz_expand(tokens, hist=b""):
    out = bytearray(hist)
    cache = [1, 1, 1, 1]
    last = 0
    for t in tokens:
        if isinstance(t, int):
            out.append(t)
            continue
        if t[0] == "m":
            last = t[1]
            cache = [t[2]] + cache[:3]
        elif t[0] == "c":
            d = cache.pop(t[1])
            cache.insert(0, d)
            last = t[2]
        elif t[0] == "s":
            cache = [t[1]] + cache[:3]
            last = 2
        elif t[0] != "r":
            continue
        for _ in range(last):
            out.append(out[-cache[0]])
    return bytes(out[len(hist):])


def delta_dec(raw, ch):
    out = bytearray(len(raw))
    p = 0
    for c in range(ch):
        prev = 0
        for i in range(c, len(raw), ch):
            prev = (prev - raw[p]) & 255
            out[i] = prev
            p += 1
    return bytes(out)


def e8_dec(raw, pos, e9):
    d = bytearray(raw)
    i = 0
    while i + 5 <= len(d):
        if d[i] == 0xE8 or (e9 and d[i] == 0xE9):
            cur = pos + i + 1
            a = unpack_from("<i", d, i + 1)[0]
            if a < 0:
                if cur + a >= 0:
                    d[i + 1:i + 5] = pack("<I", (a + 0x1000000) & 0xFFFFFFFF)
            elif a < 0x1000000:
                d[i + 1:i + 5] = pack("<I", (a - cur) & 0xFFFFFFFF)
            i += 4
        i += 1
    return bytes(d)


def arm_dec(raw, pos):
    d = bytearray(raw)
    for i in range(0, len(d) - 3, 4):
        if d[i + 3] == 0xEB:
            v = int.from_bytes(d[i:i + 3], "little") - (pos + i) // 4
            d[i:i + 3] = (v & 0xFFFFFF).to_bytes(3, "little")
    return bytes(d)


# ---------------------------------------------------------------- RAR 1.5 - 4

R3SIG = b"Rar!\x1a\x07\x00"


def r3blk(t, flags, body=b"", data=b""):
    h = pack("<BHH", t, flags, 7 + len(body)) + body
    return pack("<H", crc32(h) & 0xFFFF) + h + data


def r3main(flags=0):
    return r3blk(0x73, flags, bytes(6))


R3END = r3blk(0x7B, 0x4000)


def r3file(name, data, comp=None, method=0x30, flags=0, attr=REG, t=0x74,
           usize=None, psize=None, crc=None, high=b"", tail=b"", ver=29):
    comp = data if comp is None else comp
    body = pack("<IIBIIBBHI", len(comp) if psize is None else psize,
                len(data) if usize is None else usize, 3,
                crc32(data) if crc is None else crc, 0x58A16000, ver, method,
                len(name), attr) + high + name + tail
    return r3blk(t, flags | 0x8000, body, comp)


def r3lz(blocks, skew=False):
    w = Bits()
    for i, b in enumerate(blocks):
        w.align()
        ops = lz_ops(b, False) + [(0, 256)]
        ops += [(None, 1, 2)] if i == len(blocks) - 1 else [(None, 1, 1)]
        tabs = lz_tables(ops, False, skew)
        w.put(0, 2)
        put_table(w, sum(tabs, []))
        put_ops(w, ops, [canonical(x) for x in tabs])
    return w.data() + b"\0\0"


def vmnum(w, n):
    if n < 16:
        w.put(0, 2)
        w.put(n, 4)
    elif n < 256:
        w.put(1, 2)
        w.put(n, 8)
    elif n < 65536:
        w.put(2, 2)
        w.put(n, 16)
    else:
        w.put(3, 2)
        w.put(n, 32)


def forge(n, target):
    """Bytes of length n with the given CRC-32 whose XOR over all bytes is 0.

    libarchive recognises the standard RAR filters by length and CRC only."""
    def f(m):
        x = 0
        for b in m:
            x ^= b
        return crc32(bytes(m)) | (x << 32)
    base = f(bytes(n))
    basis = {}
    for j in range(64):
        m = bytearray(n)
        m[n - 8 + j // 8] ^= 1 << (j % 8)
        v = f(m) ^ base
        k = 1 << j
        while v:
            p = v.bit_length() - 1
            if p not in basis:
                basis[p] = (v, k)
                break
            v ^= basis[p][0]
            k ^= basis[p][1]
    t = base ^ target
    k = 0
    while t:
        v, m = basis[t.bit_length() - 1]
        t ^= v
        k ^= m
    return bytes(n - 8) + k.to_bytes(8, "little")


def r3filter(index, length, prog, regs=None):
    w = Bits()
    vmnum(w, index)
    vmnum(w, 0)
    vmnum(w, length)
    flags = 0x80 | 0x20
    if regs:
        flags |= 0x10
        w.put(sum(1 << r for r in regs), 7)
        for r in sorted(regs):
            vmnum(w, regs[r])
    vmnum(w, len(prog))
    for b in prog:
        w.put(b, 8)
    return ("f3", flags, w.data())


LZ_TOKENS = (list(b"abcdefgh-0123456789-ABCDEFGH-xyz") +
             [("m", 12, 8), ("m", 5, 20), ("r",), ("c", 1, 9), ("c", 3, 4)] +
             list(b"tail") + [("m", 40, 31)])


@seed("rar.valid__stored-unicode-exttime-symlink-dir")
def _():
    uname = "\u0444\u0430\u0439\u043b.txt"
    enc = bytearray(b"\x04")
    for i in range(0, len(uname), 4):
        part = uname[i:i + 4]
        fl = 0
        for j, c in enumerate(part):
            fl |= (1 if ord(c) >> 8 == 4 else 0) << (6 - 2 * j)
        enc.append(fl)
        enc += bytes(ord(c) & 255 for c in part)
    name = b"file.txt\0" + bytes(enc)
    ext = (pack("<H", 0xB990) + b"\x11\x22\x33" + pack("<I", 0x58A16000) + b"\x44"
           + pack("<I", 0x58A16001) + b"\x55")
    return (R3SIG + r3main()
            + r3file(b"CMT", b"a comment", t=0x7A)
            + r3file(name, TEXT, flags=0x1200, tail=ext)
            + r3file(b"dir", b"", flags=0xE0, attr=0o40755)
            + r3file(b"dir\\link", b"../file.txt", attr=0o120777) + R3END)


@seed("rar.valid__lz-huffman-two-tables")
def _():
    second = list(b"second table ") + [("s", 3), ("s", 30), ("m", 20, 60), ("r",)]
    d = lz_expand(LZ_TOKENS + second)
    return (R3SIG + r3main()
            + r3file(b"lz.bin", d, r3lz([LZ_TOKENS, second]), 0x33) + R3END)


@seed("rar.valid__ppmd-block")
def _():
    # Flag byte: PPMd + reset, order 6; then 1 MiB of model memory.
    return (R3SIG + r3main()
            + r3file(b"ppmd.bin", bytes(300), b"\xa5\x00" + bytes(96), 0x35) + R3END)


@seed("rar.valid__vm-filters-delta-e8-e8e9")
def _():
    raw1 = bytes((i * 5 + 1) & 15 for i in range(60))
    toks = [r3filter(0, 60, forge(0x1D, 0x0E06077D), {0: 3})] + list(raw1)
    out = delta_dec(raw1, 3)
    toks2 = [r3filter(0, len(X86), forge(0x35, 0xAD576887))] + list(X86)
    toks3 = [r3filter(0, len(X86), forge(0x39, 0x3CD7E57E))] + list(X86)
    return (R3SIG + r3main()
            + r3file(b"delta", out, r3lz([toks]), 0x33)
            + r3file(b"e8", e8_dec(X86, 0, False), r3lz([toks2]), 0x33)
            + r3file(b"e8e9", e8_dec(X86, 0, True), r3lz([toks3]), 0x33) + R3END)


@seed("rar.boundary__fifteen-bit-codes-long-match")
def _():
    toks = list(b"abcdefghijkl") + [("m", 227, 1), ("m", 3, 12), ("m", 4, 1)]
    return (R3SIG + r3main()
            + r3file(b"skew", lz_expand(toks), r3lz([toks], skew=True), 0x31) + R3END)


@seed("rar.boundary__large-flag-zero-and-one-byte")
def _():
    hi = pack("<II", 0, 0)
    return (R3SIG + r3main()
            + r3file(b"z", b"", flags=0x100, high=hi, method=0x33)
            + r3file(b"o", b"1", flags=0x100, high=hi)
            + r3file(b"", b"noname", flags=0x100, high=hi)
            + r3file(b"n" * 255, b"", flags=0x500, high=hi, tail=b"saltsalt") + R3END)


@seed("rar.semantic__split-flags-and-size-mismatch")
def _():
    return (R3SIG + r3main(0x0101)
            + r3file(b"part", TEXT, flags=0x03, crc=0x11111111)
            + r3file(b"part", TEXT, flags=0x01, usize=len(TEXT) * 3)
            + r3file(b"solid-first", lz_expand(LZ_TOKENS), r3lz([LZ_TOKENS]), 0x33,
                     flags=0x10, usize=9) + R3END)


@seed("rar.malformed__oversubscribed-precode")
def _():
    w = Bits()
    w.put(0, 2)
    for _ in range(20):
        w.put(1, 4)
    w.put(0x5A5A5A5A, 32)
    return (R3SIG + r3main()
            + r3file(b"bad", TEXT, w.data() + bytes(40), 0x33)
            + r3blk(0x7F, 0x8000, pack("<I", 4), b"skip") + R3END)


@seed("rar.truncated__lz-data-cut")
def _():
    toks = LZ_TOKENS + list(TEXT)
    f = r3file(b"cut", lz_expand(toks), r3lz([toks]), 0x33)
    return (R3SIG + r3main() + r3file(b"ok", b"fine") + f)[:-70]


@seed("rar.oversized__high-size-words")
def _():
    d = lz_expand(LZ_TOKENS)
    return (R3SIG + r3main()
            + r3file(b"huge", d, r3lz([LZ_TOKENS]), 0x33, flags=0x1C0,
                     high=pack("<II", 0x7FFF, 0x7FFFFFF), usize=0xFFFFFFFF))


# ---------------------------------------------------------------- RAR 5

R5SIG = b"Rar!\x1a\x07\x01\x00"


def vint(n, width=0):
    o = bytearray()
    while True:
        b = n & 127
        n >>= 7
        if n or len(o) + 1 < width:
            o.append(b | 128)
        else:
            o.append(b)
            return bytes(o)


def r5blk(t, body, extra=b"", data=None, dsize=None, flags=0):
    f = flags | (1 if extra else 0) | (2 if data is not None else 0)
    h = vint(t) + vint(f)
    if extra:
        h += vint(len(extra))
    if data is not None:
        h += vint(len(data) if dsize is None else dsize)
    h += body + extra
    h = vint(len(h)) + h
    return pack("<I", crc32(h)) + h + (data or b"")


def r5main(flags=0, extra=b""):
    return r5blk(1, vint(flags), extra)


R5END = r5blk(5, vint(0))


def r5x(t, d):
    b = vint(t) + d
    return vint(len(b)) + b


def r5file(name, data, comp=None, method=0, solid=0, dic=0, extra=b"", fflags=6,
           attr=REG, usize=None, crc=None, t=2, dsize=None, width=0):
    comp = data if comp is None else comp
    body = vint(fflags, width) + vint(len(data) if usize is None else usize, width)
    body += vint(attr, width)
    if fflags & 2:
        body += pack("<I", 1700000000)
    if fflags & 4:
        body += pack("<I", crc32(data) if crc is None else crc)
    body += vint((solid << 6) | (method << 7) | (dic << 10), width) + vint(1, width)
    body += vint(len(name), width) + name
    return r5blk(t, body, extra, comp, dsize)


def r5lz(blocks):
    allops = [lz_ops(b, True) for b in blocks]
    tabs = lz_tables(sum(allops, []), True)
    codes = [canonical(x) for x in tabs]
    out = b""
    for i, ops in enumerate(allops):
        w = Bits()
        if i == 0:
            put_table(w, sum(tabs, []))
        put_ops(w, ops, codes)
        out += r5block(w, i == 0, i == len(blocks) - 1)
    return out


def r5block(w, table, last):
    d = w.data()
    nb = 1 if len(d) < 256 else 2
    fl = ((len(w.s) - 1) % 8) | ((nb - 1) << 3) | (0x40 if last else 0) | (0x80 if table else 0)
    size = len(d).to_bytes(nb, "little")
    ck = 0x5A ^ fl
    for b in size:
        ck ^= b
    return bytes([fl, ck]) + size + d


def blake2sp(d):
    root = hashlib.blake2s(digest_size=32, fanout=8, depth=2, node_depth=1,
                           inner_size=32, last_node=True)
    for i in range(8):
        leaf = hashlib.blake2s(digest_size=32, fanout=8, depth=2, node_offset=i,
                               node_depth=0, inner_size=32, last_node=i == 7)
        for p in range(i * 64, len(d), 512):
            leaf.update(d[p:p + 64])
        root.update(leaf.digest())
    return root.digest()


def redir(t, target, flags=0):
    return r5x(5, vint(t) + vint(flags) + vint(len(target)) + target)


@seed("rar5.valid__stored-all-extra-records")
def _():
    d = TEXT * 4
    ex = (r5x(2, vint(0) + blake2sp(d))
          + r5x(3, vint(0x1F) + pack("<III", 1700000000, 1700000001, 1700000002)
                + pack("<III", 111, 222, 333))
          + r5x(4, vint(0) + vint(3))
          + r5x(6, vint(15) + vint(4) + b"user" + vint(5) + b"group" + vint(1000) + vint(1000)))
    return (R5SIG + r5main(0, r5x(1, vint(3) + vint(0) + vint(0)))
            + r5file(b"CMT", b"comment\0", t=3, fflags=4)
            + r5file(b"file.txt", d, extra=ex)
            + r5file(b"dir", b"", fflags=3, attr=0o40755)
            + r5file(b"sym", b"", extra=redir(1, b"file.txt"), attr=0o120777)
            + r5file(b"hard", b"", extra=redir(4, b"file.txt")) + R5END)


@seed("rar5.valid__lz-two-blocks-shared-table")
def _():
    second = list(b"abc") + [("m", 30, 50), ("c", 2, 17), ("r",), ("m", 9, 100)]
    d = lz_expand(LZ_TOKENS + second)
    return (R5SIG + r5main()
            + r5file(b"lz.bin", d, r5lz([LZ_TOKENS, second]), method=3) + R5END)


@seed("rar5.valid__filters-delta-e8-e8e9-arm")
def _():
    raw = bytes((i * 7 + 1) & 15 for i in range(64))
    arm = (b"\x10\x00\x00\xeb\x00\x00\xa0\xe1" * 6)
    n = len(X86)
    toks = [("f5", 0, 64, 0, 4)] + list(raw)
    toks += [("f5", 0, n, 1, 0)] + list(X86)
    toks += [("f5", 0, n, 2, 0)] + list(X86)
    toks += [("f5", 0, len(arm), 3, 0)] + list(arm)
    d = (delta_dec(raw, 4) + e8_dec(X86, 64, False) + e8_dec(X86, 64 + n, True)
         + arm_dec(arm, 64 + 2 * n))
    return (R5SIG + r5main()
            + r5file(b"filters.bin", d, r5lz([toks]), method=5) + R5END)


@seed("rar5.valid__solid-match-into-previous-file")
def _():
    t1 = list(TEXT[:45]) + [("m", 255, 45)]
    d1 = lz_expand(t1)
    t2 = [("m", 60, 290), ("m", 10, 45)] + list(b"end")
    d2 = lz_expand(t2, d1)
    return (R5SIG + r5main(4)
            + r5file(b"one", d1, r5lz([t1]), method=1)
            + r5file(b"two", d2, r5lz([t2]), method=1, solid=1) + R5END)


@seed("rar5.boundary__filter-min-length-max-channels")
def _():
    toks = [("f5", 0, 4, 0, 32)] + list(b"\1\2\3\4") + [("f5", 0, 4, 2, 0)]
    toks += list(b"\xe8\1\2\3") + [("f5", 1, 5, 1, 0)] + list(b"Q\xe8\1\0\0\0")
    d = delta_dec(b"\1\2\3\4", 32) + b"\xe8\1\2\3Q" + e8_dec(b"\xe8\1\0\0\0", 9, False)
    toks3 = list(b"abcd") + [("f5", 0, 3, 1, 0)] + list(b"efgh")
    return (R5SIG + r5main()
            + r5file(b"min", d, r5lz([toks]), method=3)
            + r5file(b"below-min", b"abcdefgh", r5lz([toks3]), method=3) + R5END)


@seed("rar5.boundary__name-2047-2048-padded-vints")
def _():
    return (R5SIG + r5main()
            + r5file(b"v", b"", width=3)
            + r5file(b"a" * 2047, b"x")
            + r5file(b"b" * 2048, b"y") + R5END)


@seed("rar5.semantic__wrong-hash-size-and-self-link")
def _():
    d = lz_expand(LZ_TOKENS)
    return (R5SIG + r5main(3)
            + r5file(b"hash", TEXT, extra=r5x(2, vint(0) + bytes(32)), crc=1)
            + r5file(b"self", b"data on link", extra=redir(4, b"self"))
            + r5file(b"dir", b"dir data", fflags=7, extra=redir(3, b"hash", 1))
            + r5file(b"short", d, r5lz([LZ_TOKENS]), method=2, usize=len(d) + 77) + R5END)


@seed("rar5.malformed__filter-type-and-extra-size")
def _():
    toks = list(b"abc") + [("f5", 0, 16, 6, 0)] + list(b"0123456789abcdef")
    return (R5SIG + r5main()
            + r5file(b"extra", b"x", extra=vint(90) + vint(3) + b"\x1f\x00")
            + r5file(b"filter", TEXT, r5lz([toks]), method=3) + R5END)


@seed("rar5.truncated__second-block-cut")
def _():
    toks = list(TEXT)
    d = lz_expand(LZ_TOKENS + toks)
    return (R5SIG + r5main() + r5file(b"cut", d, r5lz([LZ_TOKENS, toks]), method=3))[:-60]


@seed("rar5.oversized__huge-packed-and-unpacked")
def _():
    d = lz_expand(LZ_TOKENS)
    return (R5SIG + r5main()
            + r5file(b"huge", d, r5lz([LZ_TOKENS, list(b"abcdefgh")]), method=3, dic=4,
                     usize=1 << 45, dsize=1 << 44) + R5END)


# ---------------------------------------------------------------- xar

ENC = {
    "octet-stream": lambda d: d,
    "x-gzip": zlib.compress,
    "x-bzip2": bz2.compress,
    "x-lzma": lzma_alone,
    "x-xz": xz,
}
DIGEST = {0: 0, 1: 20, 2: 16}


def xdata(heap, d, enc="octet-stream", tag="data", style="sha1", pre="", **ov):
    c = ENC[enc](d) if enc in ENC else d
    off = len(heap)
    heap += c
    h = getattr(hashlib, style)
    v = dict(length=len(c), offset=off, size=len(d),
             a=h(c).hexdigest(), e=h(d).hexdigest())
    v.update(ov)
    return ('<%s>%s<length>%s</length><offset>%s</offset><size>%s</size>'
            '<encoding style="application/%s"/>'
            '<archived-checksum style="%s">%s</archived-checksum>'
            '<extracted-checksum style="%s">%s</extracted-checksum></%s>'
            % (tag, pre, v["length"], v["offset"], v["size"], enc,
               style, v["a"], style, v["e"], tag.split()[0]))


def xfile(i, name, inner="", typ="<type>file</type>", mode="0644"):
    return ('<file id="%d">%s<name>%s</name>%s<mode>%s</mode><uid>1000</uid><gid>1000</gid>'
            '<user>user</user><group>group</group><mtime>2024-01-02T03:04:05Z</mtime>'
            '<ctime>2024-01-02T03:04:05Z</ctime><atime>2024-01-02T03:04:05Z</atime></file>'
            % (i, inner, name, typ, mode))


def xar(body, heap, alg=1, hsize=28, raw=None, usize=None):
    ck = ""
    if alg:
        ck = ('<checksum style="%s"><offset>0</offset><size>%d</size></checksum>'
              % ({1: "sha1", 2: "md5"}[alg], DIGEST[alg]))
    toc = raw or ('<?xml version="1.0" encoding="UTF-8"?>\n<xar><toc>'
                  '<creation-time>2024-01-02T03:04:05</creation-time>'
                  + ck + body + '</toc></xar>')
    toc = toc.encode()
    z = zlib.compress(toc, 9)
    heap = bytearray(heap)
    if alg:
        heap[:DIGEST[alg]] = getattr(hashlib, {1: "sha1", 2: "md5"}[alg])(z).digest()
    h = b"xar!" + pack(">HHQQI", hsize, 1, len(z), len(toc) if usize is None else usize, alg)
    return h + bytes(hsize - 28) + z + bytes(heap)


def xheap(alg=1):
    return bytearray(DIGEST[alg])


@seed("xar.valid__gzip-tree-symlink-hardlink")
def _():
    h = xheap()
    b = xfile(1, "dir", xfile(2, "a.txt", xdata(h, TEXT, "x-gzip") + "<inode>7</inode>",
                              '<type link="original">hardlink</type>'),
              "<type>directory</type>", "0755")
    b += xfile(3, "hard", "", '<type link="2">hardlink</type>')
    b += xfile(4, "sym", '<link type="file">dir/a.txt</link>', "<type>symlink</type>", "0777")
    return xar(b, h)


@seed("xar.valid__md5-bzip2-and-xz")
def _():
    h = xheap(2)
    b = xfile(1, "b", xdata(h, TEXT, "x-bzip2", style="md5"))
    b += xfile(2, "x", xdata(h, TEXT, "x-xz", style="md5"))
    return xar(b, h, alg=2)


@seed("xar.valid__lzma-xattr-flags-base64-name")
def _():
    h = xheap()
    ea = xdata(h, b"attribute value", "x-gzip", tag='ea id="0"',
               pre="<name>user.test</name><fstype>ext3</fstype>")
    fl = ("<flags><UserNoDump/><UserImmutable/><SystemAppend/></flags>"
          "<ext2><NoDump/><Immutable/><AppendOnly/></ext2>")
    b = xfile(1, "PLACE", ea + xdata(h, TEXT, "x-lzma") + fl)
    b = b.replace("<name>PLACE</name>", '<name enctype="base64">bsOkbWUudHh0</name>')
    return xar(b, h)


@seed("xar.valid__no-checksum-stored-devices")
def _():
    h = xheap(0)
    dev = "<device><major>8</major><minor>1</minor></device><deviceno>2049</deviceno>"
    b = xfile(1, "plain", xdata(h, TEXT))
    b += xfile(2, "blk", dev, "<type>block special</type>", "0660")
    b += xfile(3, "chr", dev, "<type>character special</type>", "0660")
    b += xfile(4, "pipe", "", "<type>fifo</type>")
    b += xfile(5, "sock", "", "<type>socket</type>")
    return xar(b, h, alg=0)


@seed("xar.boundary__zero-and-one-byte-long-header")
def _():
    h = xheap()
    b = xfile(1, "zero", xdata(h, b"", "x-gzip")) + xfile(2, "one", xdata(h, b"1"))
    b += xfile(3, "nolen", xdata(h, b"", length=0, size=0)) + xfile(0, "")
    return xar(b, h, hsize=64)


@seed("xar.boundary__directory-depth-100")
def _():
    h = xheap()
    b = '<file id="101"><name>leaf</name><type>file</type>%s</file>' % xdata(h, b"deep")
    for i in range(100, 0, -1):
        b = '<file id="%d"><name>d</name><type>directory</type>%s</file>' % (i, b)
    return xar(b, h)


@seed("xar.semantic__overlapping-heap-wrong-digests")
def _():
    h = xheap()
    a = xdata(h, TEXT, "x-gzip", size=5, e="00" * 20)
    b = xfile(1, "a", a) + xfile(1, "same-id", xdata(h, TEXT, "x-bzip2", offset=22, a="ff" * 20))
    b += xfile(3, "dir-data", xdata(h, b"abc", size=9), "<type>directory</type>")
    b += xfile(4, "dangling", "", '<type link="99">hardlink</type>', "9999")
    return xar(b, h)


@seed("xar.malformed__mismatched-tags-unknown-encoding")
def _():
    h = xheap()
    d = xdata(h, TEXT, "x-unknown")
    raw = ('<?xml version="1.0"?><xar><toc><checksum style="sha9"><offset>-1</offset>'
           '<size>2x</size></checksum><file id="q"><name enctype="base64">***</name>'
           '<mtime>2024-13-99T99</mtime>' + d + '</file><file id="2"><name>&bogus;</toc></file></xar>')
    return xar("", h, raw=raw)


@seed("xar.truncated__heap-cut-in-bzip2")
def _():
    h = xheap()
    b = xfile(1, "ok", xdata(h, b"complete", "x-gzip"))
    b += xfile(2, "cut", xdata(h, TEXT * 2, "x-bzip2"))
    return xar(b, h)[:-50]


@seed("xar.oversized__near-int64-lengths")
def _():
    h = xheap()
    big = (1 << 63) - 1
    b = xfile(1, "big", xdata(h, TEXT, "x-gzip", length=1 << 50, size=big))
    b += xfile(2, "far", xdata(h, b"abc", offset=big - 1, size="99999999999999999999999"))
    return xar(b, h)


# ---------------------------------------------------------------- ISO 9660
# libarchive wants 32 KiB plus eight sectors before it accepts an image,
# so no image here is shorter than 24 sectors.

SEC = 2048


def b16(n):
    return pack("<H", n) + pack(">H", n)


def b32(n):
    return pack("<I", n) + pack(">I", n)


DATE = bytes([124, 5, 1, 12, 0, 0, 0])


def rec(name, ext, size, flags=0, su=b""):
    b = (b"\0" + b32(ext) + b32(size) + DATE + bytes([flags, 0, 0]) + b16(1)
         + bytes([len(name)]) + name)
    if len(name) % 2 == 0:
        b += b"\0"
    b += su
    if len(b) % 2 == 0:
        b += b"\0"
    return bytes([len(b) + 1]) + b


def isodir(me, parent, recs, dot=b"", dotdot=b""):
    return (rec(b"\0", me, SEC, 2, dot) + rec(b"\1", parent, SEC, 2, dotdot) + b"".join(recs))


def voldesc(t, root, total, esc=b"", rsize=SEC):
    v = bytearray(SEC)
    v[0] = t
    v[1:7] = b"CD001\x01"
    wide = bool(esc)
    blank = (b"\0 " * 400) if wide else (b" " * 800)
    v[8:40] = blank[:32]
    v[40:72] = ("SEED".encode("utf-16-be") if wide else b"SEED") .ljust(32, b"\0" if wide else b" ")
    v[80:88] = b32(total)
    v[88:88 + len(esc)] = esc
    v[120:132] = b16(1) + b16(1) + b16(SEC)
    v[132:140] = b32(10)
    v[140:144] = pack("<I", 19)
    v[148:152] = pack(">I", 20)
    v[156:190] = rec(b"\0", root, rsize, 2)
    v[190:813] = blank[:623]
    v[813:881] = (b"0" * 16 + b"\0") * 4
    v[881] = 1
    return bytes(v)


TERM = b"\xffCD001\x01"


def iso(sectors, total=26, claim=None, rsize=SEC):
    img = bytearray(total * SEC)
    base = {
        16: voldesc(1, 21, claim or total, rsize=rsize), 17: TERM, 18: TERM,
        19: b"\x01\x00" + pack("<IH", 21, 1) + b"\0\0",
        20: b"\x01\x00" + pack(">IH", 21, 1) + b"\0\0",
    }
    base.update(sectors)
    for s, d in base.items():
        if s * SEC + len(d) > len(img):
            raise ValueError("sector data outside image")
        img[s * SEC:s * SEC + len(d)] = d
    return bytes(img)


def susp(sig, d, ver=1):
    return sig + bytes([len(d) + 4, ver]) + d


def px(mode, nlink=1, ino=1):
    return susp(b"PX", b32(mode) + b32(nlink) + b32(0) + b32(0) + b32(ino))


def nm(name, flags=0):
    return susp(b"NM", bytes([flags]) + name)


SP = b"SP\x07\x01\xbe\xef\x00"
TF = susp(b"TF", b"\x0e" + DATE * 3)


def ce(sector, off, length):
    return susp(b"CE", b32(sector) + b32(off) + b32(length))


def zisofs(d, log2=15):
    bs = 1 << log2
    blocks = []
    for i in range(0, len(d), bs):
        b = d[i:i + bs]
        blocks.append(zlib.compress(b, 9) if any(b) else b"")
    pos = 16 + 4 * (len(blocks) + 1)
    ptrs = [pos]
    for b in blocks:
        pos += len(b)
        ptrs.append(pos)
    return (b"\x37\xe4\x53\x96\xc9\xdb\xd6\x07" + pack("<IBBH", len(d), 4, log2, 0)
            + b"".join(pack("<I", p) for p in ptrs) + b"".join(blocks))


def zf(size, log2=15):
    return susp(b"ZF", b"pz" + bytes([4, log2]) + b32(size))


@seed("iso9660.valid__rockridge-symlink-device-continuation")
def _():
    er_id = b"RRIP_1991A"
    er = susp(b"ER", bytes([len(er_id), 4, 4, 1]) + er_id + b"DESC" + b"SRC.")
    cont = nm(b"-continued-name.txt") + TF
    sl = susp(b"SL", b"\0" + b"\x04\x00" + b"\x00\x03sub" + b"\x00\x04file")
    root = isodir(21, 21, [
        rec(b"DEV.;1", 0, 0, 0, px(0o20644) + nm(b"null") + susp(b"PN", b32(1) + b32(3))),
        rec(b"FILE.TXT;1", 24, len(TEXT), 0, px(REG, 1, 5) + nm(b"long", 1)
            + ce(23, 0, len(cont))),
        rec(b"LINK.;1", 0, 0, 0, px(0o120777) + nm(b"link") + sl),
        rec(b"SUB", 22, SEC, 2, px(0o40755, 2) + nm(b"sub") + TF),
    ], SP + px(0o40755, 3) + er, px(0o40755, 3))
    sub = isodir(22, 21, [rec(b"IN.;1", 25, 5, 0, px(REG, 1, 6) + nm(b"inner"))],
                 px(0o40755, 2), px(0o40755, 3))
    return iso({21: root, 22: sub, 23: cont, 24: TEXT, 25: b"inner"})


@seed("iso9660.valid__joliet-unicode-names")
def _():
    def u(s):
        return s.encode("utf-16-be")
    root = isodir(21, 21, [rec(b"FILE.TXT;1", 24, len(TEXT))])
    jroot = isodir(22, 22, [
        rec(u("\u65e5\u672c\u8a9e file.txt;1"), 24, len(TEXT)),
        rec(u("Sub folder"), 23, SEC, 2)])
    jsub = isodir(23, 22, [rec(u("\u00fcber.txt"), 25, 4)])
    return iso({17: voldesc(2, 22, 26, b"%/E"), 21: root, 22: jroot, 23: jsub,
                24: TEXT, 25: b"uber"})


@seed("iso9660.valid__zisofs-rockridge")
def _():
    d = TEXT * 10
    z = zisofs(d)
    root = isodir(21, 21, [rec(b"Z.;1", 24, len(z), 0, px(REG) + nm(b"z.txt") + zf(len(d)))],
                  SP + px(0o40755, 2), px(0o40755, 2))
    return iso({21: root, 24: z})


@seed("iso9660.valid__multi-extent-eltorito-shared-extent")
def _():
    boot = (b"\0CD001\x01" + b"EL TORITO SPECIFICATION".ljust(32, b"\0")
            + bytes(32) + pack("<I", 22))
    cat = bytearray(64)
    cat[0] = 1
    cat[30:32] = b"\x55\xaa"
    cat[32] = 0x88
    cat[38:44] = pack("<HI", 1, 23)
    s = -sum(int.from_bytes(cat[i:i + 2], "little") for i in range(0, 32, 2)) & 0xFFFF
    cat[28:30] = pack("<H", s)
    root = isodir(21, 21, [
        rec(b"A.TXT;1", 26, 10), rec(b"B.TXT;1", 26, 10),
        rec(b"BIG.BIN;1", 24, SEC, 0x80), rec(b"BIG.BIN;1", 25, 100),
        rec(b"EMPTY.;1", 0, 0), rec(b"HIDDEN.;1", 23, 512, 1)])
    return iso({17: boot, 21: root, 22: bytes(cat), 23: b"\xeb\xfe", 24: b"1" * SEC,
                25: b"2" * 100, 26: b"shared ext"}, total=27)


@seed("iso9660.boundary__directory-fills-sector-max-records")
def _():
    recs = []
    used = len(isodir(21, 21, []))
    i = 0
    while SEC - used > 254 + 34:
        r = rec(bytes([65 + i]) * 221, 24, i)
        recs.append(r)
        used += len(r)
        i += 1
    left = SEC - used
    while left > 254:
        r = rec(b"mid%d" % left, 24, 1)
        recs.append(r)
        left -= len(r)
    n = left - 33
    if n > 0:
        recs.append(rec(b"z" * (n if n % 2 else n - 1), 24, SEC))
    return iso({21: isodir(21, 21, recs), 22: b"", 24: TEXT})


@seed("iso9660.boundary__zisofs-block-size-plus-one")
def _():
    a = b"A" * 32768 + b"B"
    b = bytes(32768) + b"C" * 32768
    za, zb, zc = zisofs(a), zisofs(b), zisofs(b"D" * 131072, 17)
    zd = zisofs(b"")
    items = [(b"A", za, 24, len(a), 15), (b"B", zb, 25, len(b), 15),
             (b"C", zc, 26, 131072, 17), (b"D", zd, 27, 0, 15)]
    root = isodir(21, 21, [rec(n + b".;1", s, len(z), 0, px(REG, 1, s) + nm(n) + zf(u, l))
                           for n, z, s, u, l in items],
                  SP + px(0o40755, 2), px(0o40755, 2))
    return iso({21: root, 24: za, 25: zb, 26: zc, 27: zd}, total=28)


@seed("iso9660.semantic__relocation-loop-and-endian-conflict")
def _():
    conflict = bytearray(rec(b"CONF.;1", 24, 50, 0, px(REG) + nm(b"conflict")))
    conflict[6:10] = pack(">I", 25)
    conflict[14:18] = pack(">I", 9999)
    root = isodir(21, 21, [
        rec(b"CL.;1", 24, 0, 0, px(0o40755) + nm(b"moved") + susp(b"CL", b32(22))),
        bytes(conflict),
        rec(b"LOOP", 21, SEC, 2, px(0o40755) + nm(b"loop")),
        rec(b"RR_MOVED", 22, SEC, 2, px(0o40755) + nm(b"rr_moved")),
    ], SP + px(0o40755, 3), px(0o40755, 3))
    moved = isodir(22, 21, [
        rec(b"DEEP", 23, SEC, 2, px(0o40755) + nm(b"deep") + susp(b"RE", b""))],
        px(0o40755), px(0o40755))
    deep = isodir(23, 22, [rec(b"F.;1", 24, 9, 0, px(0o40755) + nm(b"f"))],
                  px(0o40755), px(0o40755) + susp(b"PL", b32(23)))
    return iso({21: root, 22: moved, 23: deep, 24: TEXT})


@seed("iso9660.malformed__bad-susp-lengths")
def _():
    root = isodir(21, 21, [
        rec(b"A.;1", 24, 5, 0, px(REG) + b"NM\x03\x01" + b"\0abc"),
        rec(b"B.;1", 24, 5, 0, b"PX\x08\x01" + b32(REG)[:4] + b"TF\x05\x01\xff"),
        rec(b"C.;1", 24, 5, 0, px(0o120777) + susp(b"SL", b"\0\x00\xf0abc") + nm(b"c")),
        rec(b"D.;1", 24, 5, 0, px(REG) + susp(b"ZF", b"pz\x01\x40" + b32(5))),
        rec(b"E.;1", 24, 5, 0, b"NM\xff\x01\0overrun"),
        b"\x15" + bytes(20),
    ], SP + px(0o40755, 2), px(0o40755, 2))
    return iso({21: root, 24: TEXT})


@seed("iso9660.truncated__second-file-data-cut")
def _():
    root = isodir(21, 21, [rec(b"A.TXT;1", 24, len(TEXT)), rec(b"B.BIN;1", 25, 2 * SEC)])
    img = iso({21: root, 24: TEXT, 25: b"data" * 1024}, total=27)
    return img[:25 * SEC + 700]


@seed("iso9660.oversized__four-gigabyte-file-and-ce")
def _():
    root = isodir(21, 21, [
        rec(b"BIG.;1", 24, 0xFFFFF800, 0x80, px(REG, 1, 2) + nm(b"big")),
        rec(b"BIG.;1", 25, 0xFFFFFFFF, 0, px(REG, 1, 2) + nm(b"big")),
        rec(b"DIR", 23, 0x7FFFF800, 2, px(0o40755) + nm(b"dir")),
        rec(b"Z.;1", 26, 64, 0, px(REG, 1, 3) + nm(b"z") + zf(0xFFFFFFFF, 17)),
    ], SP + px(0o40755, 2), px(0o40755, 2))
    z = (b"\x37\xe4\x53\x96\xc9\xdb\xd6\x07" + pack("<IBBH", 0xFFFFFFFF, 4, 17, 0)
         + pack("<II", 0x20010, 0x20020))
    sub = isodir(23, 21, [rec(b"IN.;1", 24, 4, 0, px(REG) + nm(b"in"))])
    return iso({21: root, 23: sub, 24: TEXT, 26: z}, total=27, claim=0x7FFFFFFF)


# ---------------------------------------------------------------- driver

def main():
    outdir = sys.argv[1]
    failed = 0
    for name, fn in SEEDS:
        try:
            data = fn()
            if len(data) >= 65536:
                raise ValueError("seed too large: %d bytes" % len(data))
            with open(os.path.join(outdir, name), "wb") as f:
                f.write(data)
        except Exception as exc:
            failed += 1
            print("%s: %s: %s" % (name, type(exc).__name__, exc), file=sys.stderr)
    print("%d seeds written, %d failed" % (len(SEEDS) - failed, failed))


if __name__ == "__main__":
    main()
```