```python
#!/usr/bin/env python3
"""Generate deterministic seed files for fuzzing libarchive's archive readers."""
import bz2
import base64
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


# ------------------------------------------------------------------ helpers

def p16(v): return struct.pack("<H", v & 0xFFFF)
def p32(v): return struct.pack("<I", v & 0xFFFFFFFF)
def p64(v): return struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF)
def b16(v): return struct.pack(">H", v & 0xFFFF)
def b32(v): return struct.pack(">I", v & 0xFFFFFFFF)
def b64(v): return struct.pack(">Q", v & 0xFFFFFFFFFFFFFFFF)
def crc(b): return zlib.crc32(b) & 0xFFFFFFFF


def noise(tag, n):
    return hashlib.shake_128(tag.encode()).digest(n)


TEXT = b"The quick brown fox jumps over the lazy dog. " * 6
NOW = 1600000000

CRCT = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = (_c >> 1) ^ (0xEDB88320 if _c & 1 else 0)
    CRCT.append(_c)


def deflate(d):
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(d) + c.flush()


DICT = 1 << 16


def lzma1(d, pre=()):
    f = list(pre) + [{"id": lzma.FILTER_LZMA1, "dict_size": DICT,
                      "lc": 3, "lp": 0, "pb": 2}]
    return lzma.compress(d, format=lzma.FORMAT_RAW, filters=f)


def lzma2(d, pre=()):
    f = list(pre) + [{"id": lzma.FILTER_LZMA2, "dict_size": DICT}]
    return lzma.compress(d, format=lzma.FORMAT_RAW, filters=f)


def xz(d):
    return lzma.compress(d, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32,
                         filters=[{"id": lzma.FILTER_LZMA2, "dict_size": DICT}])


def lzma_alone(d):
    return lzma.compress(d, format=lzma.FORMAT_ALONE,
                         filters=[{"id": lzma.FILTER_LZMA1, "dict_size": DICT}])


def zstd_frame(raw, rle, count):
    """Hand-made zstd frame: one raw block and one RLE block (< 256 bytes)."""
    total = len(raw) + count
    return (b"\x28\xb5\x2f\xfd\x20" + bytes([total])
            + p32(len(raw) << 3)[:3] + raw
            + p32(1 | (1 << 1) | (count << 3))[:3] + rle)


def ppmd_one(sym, lead=b""):
    """Range-coded PPMd stream for one byte, coded in the initial model."""
    r = 0xFFFFFFFF // 257
    return lead + b32(sym * r + r // 2) + b"\0" * 6


class Bits:
    def __init__(self):
        self.v = 0
        self.n = 0

    def put(self, v, n):
        if n:
            self.v = (self.v << n) | (v & ((1 << n) - 1))
            self.n += n

    def data(self):
        pad = -self.n % 8
        return (self.v << pad).to_bytes((self.n + pad) // 8, "big")


X86 = (b"\x55\x89\xe5\x83\xec\x10"
       + b"".join(b"\xe8" + p32(0x100 + 16 * i) + b"\x89\x45\xfc\xe9"
                  + p32(0x40 + i) + b"\x0f\x84" + p32(0x20 + i) + b"\x90\x90"
                  for i in range(8)) + b"\xc9\xc3\x90\x90\x90\x90")

# ---------------------------------------------------------------------- ZIP


class Zip:
    def __init__(self):
        self.out = bytearray()
        self.cd = []

    def add(self, name, data=b"", method=0, body=None, flags=0, lx=b"",
            cx=None, dd="", crcv=None, csize=None, usize=None, lcsize=None,
            lusize=None, attr=0o100644 << 16, sig=b"PK\x03\x04",
            cmethod=None, comment=b"", ver=20):
        body = data if body is None else body
        c = crc(data) if crcv is None else crcv
        cs = len(body) if csize is None else csize
        us = len(data) if usize is None else usize
        cx = lx if cx is None else cx
        if dd:
            flags |= 8
            loc = (0, 0, 0)
        else:
            loc = (c, cs if lcsize is None else lcsize,
                   us if lusize is None else lusize)
        off = len(self.out)
        self.out += sig + struct.pack("<HHHHHIIIHH", ver, flags, method,
                                      0x6000, 0x5A21, *loc, len(name), len(lx))
        self.out += name + lx + body
        if dd == "sig":
            self.out += b"PK\x07\x08" + struct.pack("<III", c, cs, us)
        elif dd == "64":
            self.out += b"PK\x07\x08" + struct.pack("<IQQ", c, len(body), len(data))
        elif dd == "bare":
            self.out += struct.pack("<III", c, cs, us)
        self.cd.append(
            b"PK\x01\x02" + struct.pack(
                "<HHHHHHIIIHHHHHII", 0x031E, ver, flags,
                method if cmethod is None else cmethod, 0x6000, 0x5A21,
                c, cs, us, len(name), len(cx), len(comment), 0, 0, attr, off)
            + name + cx + comment)

    def finish(self, comment=b"", z64=False, count=None):
        cd = b"".join(self.cd)
        off = len(self.out)
        n = len(self.cd) if count is None else count
        out = bytes(self.out) + cd
        if z64:
            pos = len(out)
            out += b"PK\x06\x06" + struct.pack("<QHHIIQQQQ", 44, 45, 45, 0, 0,
                                               n, n, len(cd), off)
            out += b"PK\x06\x07" + struct.pack("<IQI", 0, pos, 1)
            return out + b"PK\x05\x06" + struct.pack(
                "<HHHHIIH", 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
                len(comment)) + comment
        return out + b"PK\x05\x06" + struct.pack(
            "<HHHHIIH", 0, 0, n & 0xFFFF, n & 0xFFFF, len(cd), off,
            len(comment)) + comment


def zx(i, d):
    return p16(i) + p16(len(d)) + d


def zip_lzma(d):
    return b"\x09\x14" + p16(5) + b"\x5d" + p32(DICT) + lzma1(d)


def zipcrypto(d, check, pw=b"secret"):
    k = [0x12345678, 0x23456789, 0x34567890]

    def upd(b):
        k[0] = CRCT[(k[0] ^ b) & 255] ^ (k[0] >> 8)
        k[1] = ((k[1] + (k[0] & 255)) * 134775813 + 1) & 0xFFFFFFFF
        k[2] = CRCT[(k[2] ^ (k[1] >> 24)) & 255] ^ (k[2] >> 8)

    for b in pw:
        upd(b)
    out = bytearray()
    for b in noise("zipcrypto", 11) + bytes([check]) + d:
        t = (k[2] | 2) & 0xFFFF
        out.append(b ^ (((t * (t ^ 1)) >> 8) & 255))
        upd(b)
    return bytes(out)


def make_sbox():
    s = [0] * 256
    p = q = 1
    while True:
        p = (p ^ (p << 1) ^ (0x11B if p & 0x80 else 0)) & 0xFF
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q
        for r in range(1, 5):
            x ^= ((q << r) | (q >> (8 - r))) & 0xFF
        s[p] = x ^ 0x63
        if p == 1:
            break
    s[0] = 0x63
    return s


def aes_encryptor(key):
    s = make_sbox()
    nk = len(key) // 4
    rounds = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (rounds + 1)):
        t = list(w[-1])
        if i % nk == 0:
            t = [s[x] for x in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = ((rcon << 1) ^ (0x11B if rcon & 0x80 else 0)) & 0xFF
        elif nk > 6 and i % nk == 4:
            t = [s[x] for x in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    rk = [sum(w[4 * r:4 * r + 4], []) for r in range(rounds + 1)]

    def x2(v):
        return ((v << 1) ^ (0x11B if v & 0x80 else 0)) & 0xFF

    def enc(block):
        st = [a ^ b for a, b in zip(block, rk[0])]
        for r in range(1, rounds + 1):
            st = [s[st[(i + 4 * (i % 4)) % 16]] for i in range(16)]
            if r != rounds:
                ns = []
                for c in range(0, 16, 4):
                    a = st[c:c + 4]
                    t = a[0] ^ a[1] ^ a[2] ^ a[3]
                    ns += [a[i] ^ t ^ x2(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
                st = ns
            st = [a ^ b for a, b in zip(st, rk[r])]
        return bytes(st)
    return enc


def winzip_aes(d, strength, pw=b"secret"):
    klen = 8 + 8 * strength
    salt = noise("aes-salt", klen // 2)
    dk = hashlib.pbkdf2_hmac("sha1", pw, salt, 1000, 2 * klen + 2)
    enc = aes_encryptor(dk[:klen])
    ct = bytearray()
    for i in range(0, len(d), 16):
        ks = enc((i // 16 + 1).to_bytes(16, "little"))
        ct += bytes(a ^ b for a, b in zip(d[i:i + 16], ks))
    mac = hmac.new(dk[klen:2 * klen], bytes(ct), hashlib.sha1).digest()[:10]
    return salt + dk[-2:] + bytes(ct) + mac


@seed("zip.valid__descriptor-symlink-unix-extras")
def _():
    z = Zip()
    ut = zx(0x5455, b"\x07" + p32(NOW) + p32(NOW + 1) + p32(NOW + 2))
    ux = zx(0x7875, b"\x01\x04" + p32(1000) + b"\x04" + p32(100))
    z.add(b"d/", attr=(0o40755 << 16) | 0x10, lx=ut + ux,
          cx=zx(0x5455, b"\x07" + p32(NOW)) + ux)
    z.add(b"d/stored.txt", b"stored data\n", lx=ut + ux,
          cx=zx(0x5455, b"\x07" + p32(NOW)) + ux, comment=b"a comment")
    z.add(b"d/deflated.txt", TEXT, 8, deflate(TEXT), dd="sig")
    z.add(b"link", b"d/stored.txt", attr=0o120777 << 16)
    name = b"u_.txt"
    z.add(name, b"unicode path", flags=0x800, lx=zx(
        0x7075, b"\x01" + p32(crc(name)) + "u\u00e9.txt".encode()))
    z.add(b"old", b"x", lx=zx(0x5855, p32(NOW) + p32(NOW) + p16(5) + p16(6))
          + zx(0x7855, p16(5) + p16(6)))
    return z.finish(b"archive comment")


@seed("zip.valid__zip64-extra-and-end-records")
def _():
    z = Zip()
    d = b"zip64 stored entry"
    z.add(b"a64.txt", d, lx=zx(1, p64(len(d)) + p64(len(d))),
          csize=0xFFFFFFFF, usize=0xFFFFFFFF, ver=45)
    c = deflate(TEXT)
    z.add(b"b64.txt", TEXT, 8, c, dd="64", lx=zx(1, p64(0) + p64(0)),
          cx=zx(1, p64(len(TEXT)) + p64(len(c))),
          csize=0xFFFFFFFF, usize=0xFFFFFFFF, ver=45)
    return z.finish(z64=True)


@seed("zip.valid__zipcrypto-and-winzip-aes")
def _():
    z = Zip()
    z.add(b"trad.txt", TEXT, 8, zipcrypto(deflate(TEXT), crc(TEXT) >> 24), flags=1)
    d = b"plain stored, traditional encryption"
    z.add(b"trad0.txt", d, 0, zipcrypto(d, crc(d) >> 24), flags=1)
    z.add(b"aes256.txt", TEXT, 99, winzip_aes(deflate(TEXT), 3), flags=1, crcv=0,
          lx=zx(0x9901, p16(2) + b"AE\x03" + p16(8)), ver=51)
    z.add(b"aes128.txt", d, 99, winzip_aes(d, 1), flags=1,
          lx=zx(0x9901, p16(1) + b"AE\x01" + p16(0)), ver=51)
    return z.finish()


@seed("zip.valid__bzip2-lzma-xz-zstd-methods")
def _():
    z = Zip()
    z.add(b"b.bz2", TEXT, 12, bz2.compress(TEXT), ver=46)
    z.add(b"l.lzma", TEXT, 14, zip_lzma(TEXT), flags=2, ver=63)
    z.add(b"x.xz", TEXT, 95, xz(TEXT), ver=63)
    z.add(b"z.zst", b"zstd raw block" + b"R" * 100, 93,
          zstd_frame(b"zstd raw block", b"R", 100), ver=63)
    return z.finish()


@seed("zip.boundary__eocd-at-edge-of-16k-search")
def _():
    z = Zip()
    z.add(b"a", b"")
    z.add(b"b", b"1")
    z.add(b"c", b"", 8, deflate(b""))
    return z.finish(b"c" * (16384 - 22 - 1))


@seed("zip.boundary__minimal-extra-field-sizes")
def _():
    z = Zip()
    ids = (0x0001, 0x5455, 0x5855, 0x6C78, 0x7075, 0x7855, 0x7875, 0x9901)
    z.add(b"zero-extras", b"0", lx=b"".join(zx(i, b"") for i in ids))
    z.add(b"short-ut", b"1", lx=zx(0x5455, b"\x07" + p32(0xFFFFFFFF) + b"\0\0\0"))
    z.add(b"short-ux", b"2", lx=zx(0x7875, b"\x01\x04" + p32(0xFFFFFFFF) + b"\x04"))
    z.add(b"short-7075", b"3", lx=zx(0x7075, b"\x01" + p32(crc(b"short-7075"))))
    z.add(b"short-64", b"4", lx=zx(1, p64(1)[:7]))
    z.add(b"", b"empty name")
    z.add(b"tail", b"5", lx=b"\0\0\0")
    return z.finish()


@seed("zip.semantic__local-central-disagree-ppmd")
def _():
    z = Zip()
    z.add(b"badcrc.txt", b"crc is wrong", crcv=0xDEADBEEF)
    z.add(b"sizes.txt", TEXT, 8, deflate(TEXT), lcsize=7, lusize=9999)
    z.add(b"method.txt", b"method differs", 0, cmethod=8)
    z.add(b"dir-with-data/", b"directory data", attr=0o40755 << 16)
    z.add(b"ppmd", b"A" * 40, 98,
          p16(5 | (0 << 4)) + ppmd_one(65) + noise("ppmd8", 60), ver=63)
    return z.finish()


@seed("zip.malformed__lzma-props-and-local-signature")
def _():
    z = Zip()
    z.add(b"badprops", TEXT, 14,
          b"\x09\x14" + p16(6) + b"\xff" + p32(DICT) + lzma1(TEXT))
    z.add(b"badxz", TEXT, 95, b"\xfd7zXZ\x01" + xz(TEXT)[6:])
    z.add(b"badaes", b"q" * 40, 99, flags=1,
          lx=zx(0x9901, p16(3) + b"AX\x07" + p16(99)))
    z.add(b"badmethod", b"data", 77)
    z.add(b"badsig", b"data", sig=b"PK\x03\x05")
    return z.finish()


@seed("zip.truncated__streaming-deflate-cut")
def _():
    z = Zip()
    xl = zx(0x6C78, b"\x05" + p16(0x031E) + p32(0o100600 << 16))
    z.add(b"first.txt", TEXT, 8, deflate(TEXT), dd="sig", lx=xl)
    data = noise("trunc", 300) + TEXT
    body = deflate(data)
    z.add(b"cut.bin", data, 8, body)
    return bytes(z.out[:len(z.out) - len(body) // 2])


@seed("zip.oversized__zip64-sizes-and-entry-count")
def _():
    z = Zip()
    z.add(b"huge.bin", TEXT, 8, deflate(TEXT), csize=0xFFFFFFFF, usize=0xFFFFFFFF,
          lx=zx(1, p64((1 << 62) + 5) + p64(1 << 40)), ver=45)
    z.add(b"huge-stored", b"tiny", csize=0x7FFFFFFF, usize=0xFFFFFFFE)
    return z.finish(z64=True, count=1 << 40)


# -------------------------------------------------------------------- 7-Zip

def num(v):
    for n in range(8):
        if v < 1 << (7 * (n + 1)):
            first = ((0xFF00 >> n) & 0xFF) | (v >> (8 * n))
            return bytes([first]) + (v & ((1 << (8 * n)) - 1)).to_bytes(n, "little")
    return b"\xff" + p64(v)


def wide(v):
    return b"\xff" + p64(v)


C_COPY = (b"\x00", b"", 1, 1)
C_LZMA1 = (b"\x03\x01\x01", b"\x5d" + p32(DICT), 1, 1)
C_LZMA2 = (b"\x21", b"\x08", 1, 1)
C_DEFLATE = (b"\x04\x01\x08", b"", 1, 1)
C_BZIP2 = (b"\x04\x02\x02", b"", 1, 1)
C_ZSTD = (b"\x04\xf7\x11\x01", b"\x01\x05\x03\x00\x00", 1, 1)
C_X86 = (b"\x03\x03\x01\x03", b"", 1, 1)
C_BCJ2 = (b"\x03\x03\x01\x1b", b"", 4, 1)
C_ARM = (b"\x03\x03\x05\x01", b"", 1, 1)
C_PPC = (b"\x03\x03\x02\x05", b"", 1, 1)
C_DELTA4 = (b"\x03", b"\x03", 1, 1)
C_AES = (b"\x06\xf1\x07\x01", b"\x53\x07" + noise("7zaes", 8), 1, 1)


def c_ppmd(order, mem):
    return (b"\x03\x04\x01", bytes([order]) + p32(mem), 1, 1)


def folder(coders, packs, parts, unsizes=None, binds=(), packed=(), crcs=None):
    total = sum(map(len, parts))
    return {"coders": coders, "packs": packs, "parts": parts,
            "unsizes": unsizes or [total] * len(coders), "binds": binds,
            "packed": packed, "crcs": crcs or [crc(p) for p in parts]}


def filtered(main, filt, packed, plain):
    return folder([main, filt], [packed], [plain], binds=[(1, 0)])


def sz_streams(folders, pos, sub=True, n=num):
    packs = [p for f in folders for p in f["packs"]]
    o = b"\x06" + n(pos) + n(len(packs)) + b"\x09"
    o += b"".join(n(len(p)) for p in packs) + b"\x00"
    o += b"\x07\x0b" + n(len(folders)) + b"\x00"
    for f in folders:
        o += n(len(f["coders"]))
        for cid, props, nin, nout in f["coders"]:
            cplx = (nin, nout) != (1, 1)
            o += bytes([len(cid) | (0x10 if cplx else 0) | (0x20 if props else 0)])
            o += cid
            if cplx:
                o += n(nin) + n(nout)
            if props:
                o += n(len(props)) + props
        for a, b in f["binds"]:
            o += n(a) + n(b)
        for i in f["packed"]:
            o += n(i)
    o += b"\x0c" + b"".join(n(s) for f in folders for s in f["unsizes"])
    if not sub:
        o += b"\x0a\x01" + b"".join(p32(f["crcs"][0]) for f in folders)
    o += b"\x00"
    if sub:
        o += b"\x08\x0d" + b"".join(n(len(f["parts"])) for f in folders)
        o += b"\x09" + b"".join(n(len(p)) for f in folders for p in f["parts"][:-1])
        o += b"\x0a\x01" + b"".join(p32(c) for f in folders for c in f["crcs"])
        o += b"\x00"
    return o + b"\x00"


def bitvec(flags):
    b = Bits()
    for f in flags:
        b.put(1 if f else 0, 1)
    return b.data()


def sz_files(files, n=num, names=None, extra=b""):
    """files: list of (name, kind, mode); kind in data/empty/dir/anti."""
    def prop(i, d):
        return bytes([i]) + n(len(d)) + d
    o = b"\x05" + n(len(files))
    empties = [f for f in files if f[1] != "data"]
    if empties:
        o += prop(0x0E, bitvec(f[1] != "data" for f in files))
        o += prop(0x0F, bitvec(f[1] in ("empty", "anti") for f in empties))
        if any(f[1] == "anti" for f in empties):
            o += prop(0x10, bitvec(f[1] == "anti" for f in empties))
    if names is None:
        names = b"".join(f[0].encode("utf-16-le") + b"\0\0" for f in files)
    o += prop(0x11, b"\x00" + names)
    ft = (NOW + 11644473600) * 10000000
    for pid in (0x12, 0x13, 0x14):
        o += prop(pid, b"\x01\x00" + b"".join(p64(ft + i) for i in range(len(files))))
    o += prop(0x15, b"\x01\x00" + b"".join(
        p32((f[2] << 16) | 0x8000 | (0x10 if f[1] == "dir" else 0x20)) for f in files))
    o += prop(0x19, b"\0\0\0")
    return o + extra + b"\x00"


def sz_wrap(packed, header):
    start = p64(len(packed)) + p64(len(header)) + p32(crc(header))
    return (b"7z\xbc\xaf\x27\x1c\x00\x04" + p32(crc(start)) + start
            + packed + header)


def sz_archive(folders, files, encode=False, n=num, **kw):
    packed = b"".join(p for f in folders for p in f["packs"])
    h = b"\x01"
    if folders:
        h += b"\x04" + sz_streams(folders, 0, n=n)
    h += sz_files(files, n=n, **kw) + b"\x00"
    if encode:
        comp = lzma1(h)
        pos = len(packed)
        packed += comp
        h = b"\x17" + sz_streams([folder([C_LZMA1], [comp], [h])], pos, sub=False)
    return sz_wrap(packed, h)


def bcj2(data):
    main, call, jump, rc = bytearray(), bytearray(), bytearray(), bytearray()
    probs = [1024] * 258
    st = {"low": 0, "rng": 0xFFFFFFFF, "cache": 0, "size": 1}

    def shift():
        low = st["low"]
        if low < 0xFF000000 or low > 0xFFFFFFFF:
            carry = low >> 32
            while st["size"]:
                rc.append((st["cache"] + carry) & 255)
                st["cache"] = 255
                st["size"] -= 1
            st["cache"] = (low >> 24) & 255
        st["size"] += 1
        st["low"] = (low & 0xFFFFFF) << 8

    def bit(i, b):
        bound = (st["rng"] >> 11) * probs[i]
        if b:
            st["low"] += bound
            st["rng"] -= bound
            probs[i] -= probs[i] >> 5
        else:
            st["rng"] = bound
            probs[i] += (2048 - probs[i]) >> 5
        while st["rng"] < 1 << 24:
            st["rng"] = (st["rng"] << 8) & 0xFFFFFFFF
            shift()

    prev = i = 0
    while i < len(data):
        b = data[i]
        main.append(b)
        i += 1
        if not ((b & 0xFE) == 0xE8 or (prev == 0x0F and (b & 0xF0) == 0x80)):
            prev = b
            continue
        if i == len(data):
            break
        idx = prev if b == 0xE8 else 256 if b == 0xE9 else 257
        if i + 4 <= len(data):
            bit(idx, 1)
            rel = int.from_bytes(data[i:i + 4], "little")
            (call if b == 0xE8 else jump).extend(b32(rel + i + 4))
            prev = rel >> 24
            i += 4
        else:
            bit(idx, 0)
            prev = b
    for _ in range(5):
        shift()
    return bytes(main), bytes(call), bytes(jump), bytes(rc)


@seed("7zip.valid__solid-lzma-encoded-header-empty-files")
def _():
    parts = [b"first file\n", TEXT, b"third"]
    f = folder([C_LZMA1], [lzma1(b"".join(parts))], parts)
    return sz_archive([f], [
        ("dir", "dir", 0o40755), ("dir/one.txt", "data", 0o100644),
        ("empty", "empty", 0o100600), ("dir/two.txt", "data", 0o100644),
        ("gone", "anti", 0o100644), ("\u00fcn\u00ef.txt", "data", 0o100755)],
        encode=True)


@seed("7zip.valid__branch-and-delta-filters")
def _():
    arm = b"".join(p32(0xEB000000 + i) + p32(0xE1A00000) for i in range(24))
    ppc = b"".join(b32(0x48000001 + 4 * i) + b32(0x60000000) for i in range(24))
    wave = b"".join(p32(i * 65537) for i in range(64))
    folders = [
        filtered(C_LZMA1, C_X86, lzma1(X86, [{"id": lzma.FILTER_X86}]), X86),
        filtered(C_LZMA2, C_X86, lzma2(X86, [{"id": lzma.FILTER_X86}]), X86),
        filtered(C_LZMA2, C_DELTA4,
                 lzma2(wave, [{"id": lzma.FILTER_DELTA, "dist": 4}]), wave),
        filtered(C_LZMA2, C_ARM, lzma2(arm, [{"id": lzma.FILTER_ARM}]), arm),
        filtered(C_LZMA2, C_PPC, lzma2(ppc, [{"id": lzma.FILTER_POWERPC}]), ppc),
    ]
    names = ["x86-1.bin", "x86-2.bin", "wave", "arm.bin", "ppc.bin"]
    return sz_archive(folders, [(n, "data", 0o100755) for n in names])


@seed("7zip.valid__bcj2-four-streams")
def _():
    code = X86 * 2
    main, call, jump, rc = bcj2(code)
    f = folder([C_LZMA1, C_BCJ2], [lzma1(main), call, jump, rc], [code],
               unsizes=[len(main), len(code)], binds=[(1, 0)], packed=(0, 2, 3, 4))
    return sz_archive([f], [("prog.exe", "data", 0o100755)])


@seed("7zip.valid__copy-deflate-bzip2-zstd-ppmd")
def _():
    zs = b"zstd in 7z" + b"z" * 90
    folders = [
        folder([C_COPY], [b"target.txt" + b"copied"], [b"target.txt", b"copied"]),
        folder([C_DEFLATE], [deflate(TEXT)], [TEXT]),
        folder([C_BZIP2], [bz2.compress(TEXT)], [TEXT]),
        folder([C_ZSTD], [zstd_frame(b"zstd in 7z", b"z", 90)], [zs]),
        folder([c_ppmd(6, 1 << 16)], [ppmd_one(0x50, b"\0")], [b"P"]),
    ]
    return sz_archive(folders, [
        ("link", "data", 0o120777), ("target.txt", "data", 0o100644),
        ("d.txt", "data", 0o100644), ("b.txt", "data", 0o100644),
        ("z.txt", "data", 0o100644), ("p.txt", "data", 0o100644)])


@seed("7zip.boundary__ppmd-order-and-memory-limits")
def _():
    folders = [folder([c_ppmd(o, m)], [ppmd_one(0x41 + i, b"\0")], [bytes([0x41 + i])])
               for i, (o, m) in enumerate([(2, 1 << 11), (64, 1 << 11),
                                           (64, (1 << 11) + 1), (65, 1 << 11)])]
    return sz_archive(folders, [("p%d" % i, "data", 0o100644) for i in range(4)])


@seed("7zip.boundary__nine-empty-files-wide-numbers")
def _():
    files = [("e%d" % i, "empty", 0o100644) for i in range(8)]
    files.append(("n" * 255, "dir", 0o40755))
    return sz_archive([], files, n=wide)


@seed("7zip.semantic__bad-crc-aes-coder-short-lzma2")
def _():
    folders = [
        folder([C_COPY], [b"checksum mismatch"], [b"checksum mismatch"],
               crcs=[0x12345678]),
        folder([C_AES, C_LZMA1], [lzma1(TEXT)], [TEXT], binds=[(1, 0)]),
        folder([C_LZMA2], [lzma2(b"short")], [b"x" * 500]),
    ]
    return sz_archive(folders, [("crc", "data", 0o100644), ("enc", "data", 0o100644),
                                ("dir-with-data", "data", 0o40755)])


@seed("7zip.malformed__self-bound-coder-unterminated-name")
def _():
    f = folder([C_LZMA1, C_X86], [lzma1(X86)], [X86], binds=[(1, 1)])
    return sz_archive([f], [("abc", "data", 0o100644)],
                      names="abc".encode("utf-16-le") + b"\0",
                      extra=b"\x7e\x02\x00\x00")


@seed("7zip.truncated__cut-inside-files-info")
def _():
    f = folder([C_LZMA2], [lzma2(TEXT)], [TEXT])
    a = sz_archive([f], [("cut-name-%d" % i, "data" if i == 0 else "empty", 0o100644)
                         for i in range(5)])
    return a[:-150]


@seed("7zip.oversized__terabyte-unpack-size")
def _():
    big = 1 << 40
    f1 = folder([C_LZMA2], [lzma2(TEXT)], [TEXT], unsizes=[big])
    f2 = folder([C_BZIP2], [bz2.compress(TEXT)], [TEXT], unsizes=[(1 << 62) + 1])
    return sz_archive([f1, f2], [("big1", "data", 0o100644), ("big2", "data", 0o100644)])


# -------------------------------------------- shared LZ/Huffman code for RAR

def make_slots(count, width):
    bases, bits, b = [], [], 0
    for i in range(count):
        n = width(i)
        bases.append(b)
        bits.append(n)
        b += 1 << n
    return bases, bits


LBASE, LBITS = make_slots(28, lambda i: 0 if i < 8 else i // 4 - 1)
OBASE, OBITS = make_slots(36, lambda i: 0 if i < 4 else i // 2 - 1)
SBASE, SBITS = [0, 4, 8, 16, 32, 64, 128, 192], [2, 2, 3, 4, 5, 6, 6, 6]
SIZES3 = (299, 60, 17, 28)
SIZES5 = (306, 64, 16, 44)


def slot(v, bases):
    i = len(bases) - 1
    while bases[i] > v:
        i -= 1
    return i, v - bases[i]


def lz_syms(ops, v5):
    """Turn operations into (table, symbol, [(value, bits)...]) items."""
    out = []
    first_len = 262 if v5 else 271
    first_old = 258 if v5 else 259
    for op in ops:
        k = op[0]
        if k == "lit":
            out += [(0, b, []) for b in op[1]]
        elif k == "match":
            off, ln = op[1], op[2]
            if v5:
                ln -= 2 + (off > 0x100) + (off > 0x2000) + (off > 0x40000)
            else:
                ln -= 3 + (off >= 0x2000) + (off >= 0x40000)
            s, d = slot(ln, LBASE)
            out.append((0, first_len + s, [(d, LBITS[s])]))
            s, d = slot(off - 1, OBASE)
            if OBITS[s] >= 4:
                out.append((1, s, [(d >> 4, OBITS[s] - 4)]))
                out.append((2, d & 15, []))
            else:
                out.append((1, s, [(d, OBITS[s])]))
        elif k == "old":
            out.append((0, first_old + op[1], []))
            s, d = slot(op[2] - 2, LBASE)
            out.append((3, s, [(d, LBITS[s])]))
        elif k == "short":
            s, d = slot(op[1] - 1, SBASE)
            out.append((0, 263 + s, [(d, SBITS[s])]))
        elif k == "rep":
            out.append((0, 257 if v5 else 258, []))
        elif k == "end":
            out.append((0, 256, [(1, 2)]))
        elif k == "vm":
            out.append((0, 257, [(b, 8) for b in op[1]]))
        elif k == "filter5":
            _, start, length, typ, ch = op
            ex = []
            for v in (start, length):
                n = max(1, (v.bit_length() + 7) // 8)
                ex.append((n - 1, 2))
                ex += [(b, 8) for b in v.to_bytes(n, "little")]
            ex.append((typ, 3))
            if typ == 0:
                ex.append((ch - 1, 5))
            out.append((0, 256, ex))
    return out


def lz_sim(ops, pre=b""):
    w = bytearray(pre)
    old, last = [], 0

    def copy(off, n):
        for _ in range(n):
            w.append(w[-off])
    for op in ops:
        k = op[0]
        if k == "lit":
            w += op[1]
        elif k in ("match", "old", "short"):
            off = old.pop(op[1]) if k == "old" else op[1]
            last = 2 if k == "short" else op[2]
            old = ([off] + old)[:4]
            copy(off, last)
        elif k == "rep":
            copy(old[0], last)
    return bytes(w[len(pre):])


def flat(used, total):
    used = sorted(set(used))
    k = 1
    while (1 << k) < len(used):
        k += 1
    have = set(used)
    pool = used + [s for s in range(total) if s not in have]
    lens = [0] * total
    for s in pool[:1 << k]:
        lens[s] = k
    return lens


def canon(lens):
    codes, c = {}, 0
    for n in range(1, 16):
        for s, ln in enumerate(lens):
            if ln == n:
                codes[s] = (c, n)
                c += 1
        c <<= 1
    return codes


def tables_for(syms, sizes):
    return [flat([s for t, s, _ in syms if t == i], n) for i, n in enumerate(sizes)]


def put_tables(bits, tables):
    lens = sum(tables, [])
    toks, i = [], 0
    while i < len(lens):
        j = i
        while j < len(lens) and lens[j] == lens[i]:
            j += 1
        n, v = j - i, lens[i]
        if v:
            toks.append((v, 0, 0))
            n -= 1
        while n >= 3:
            big = n >= 11
            t = min(n, 138 if big else 10)
            toks.append(((16 if v else 18) + big, t - (11 if big else 3),
                         7 if big else 3))
            n -= t
        toks += [(v, 0, 0)] * n
        i = j
    pre = flat([t[0] for t in toks], 20)
    for v in pre:
        bits.put(v, 4)
    codes = canon(pre)
    for s, v, n in toks:
        bits.put(*codes[s])
        bits.put(v, n)


def put_syms(bits, syms, tables):
    codes = [canon(t) for t in tables]
    for t, s, extra in syms:
        bits.put(*codes[t][s])
        for v, n in extra:
            bits.put(v, n)


def delta_encode(d, ch):
    out = bytearray()
    for c in range(ch):
        prev = 0
        for i in range(c, len(d), ch):
            out.append((prev - d[i]) & 255)
            prev = d[i]
    return bytes(out)


def e8_encode(d, base, e9):
    out = bytearray(d)
    i = 0
    while i <= len(d) - 5:
        if d[i] == 0xE8 or (e9 and d[i] == 0xE9):
            v = int.from_bytes(d[i + 1:i + 5], "little") + base + i + 1
            if v < 0x1000000:
                out[i + 1:i + 5] = p32(v)
            i += 5
        else:
            i += 1
    return bytes(out)


# -------------------------------------------------------------- RAR 1.5 to 4

RAR_SIG = b"Rar!\x1a\x07\x00"
DOS_TIME = 0x5A216000


def rar_block(t, flags, body=b"", data=b""):
    h = bytes([t]) + p16(flags) + p16(7 + len(body)) + body
    return p16(crc(h)) + h + data


def rar_main(flags=0):
    return rar_block(0x73, flags, b"\0" * 6)


RAR_END = rar_block(0x7B, 0x4000)


def rar_file(name, plain=b"", packed=None, method=0x30, flags=0, attr=0o100644,
             host=3, tail=b"", unp=None, pack=None, crcv=None, high=None, typ=0x74):
    packed = plain if packed is None else packed
    if high is not None:
        flags |= 0x100
    body = p32(len(packed) if pack is None else pack)
    body += p32(len(plain) if unp is None else unp) + bytes([host])
    body += p32(crc(plain) if crcv is None else crcv) + p32(DOS_TIME)
    body += bytes([29, method]) + p16(len(name)) + p32(attr)
    if high is not None:
        body += p32(high[0]) + p32(high[1])
    return rar_block(typ, flags | 0x8000, body + name + tail, packed)


def rar3_lz(ops):
    syms = lz_syms(ops, False)
    tabs = tables_for(syms, SIZES3)
    b = Bits()
    b.put(0, 2)
    put_tables(b, tabs)
    put_syms(b, syms, tabs)
    return b.data() + b"\0\0"


def forge_crc(prefix, target):
    rev = {t >> 24: i for i, t in enumerate(CRCT)}
    st, idx = target ^ 0xFFFFFFFF, []
    for _ in range(4):
        i = rev[st >> 24]
        idx.append(i)
        st = ((st ^ CRCT[i]) << 8) & 0xFFFFFFFF
    cur, out = crc(prefix) ^ 0xFFFFFFFF, bytearray()
    for i in reversed(idx):
        out.append((cur & 255) ^ i)
        cur = (cur >> 8) ^ CRCT[i]
    return prefix + bytes(out)


def vm_code(length, target):
    """Bytecode with the length, CRC32 and XOR byte of a standard RAR filter."""
    for c in range(65536):
        code = forge_crc(bytes([c & 255, 0, c >> 8]) + b"\0" * (length - 7), target)
        x = 0
        for b in code:
            x ^= b
        if x == 0:
            return code
    raise ValueError("no bytecode found")


VM = {"delta": (0x1D, 0x0E06077D), "e8": (0x35, 0xAD576887),
      "e8e9": (0x39, 0x3CD7E57E), "rgb": (0x95, 0x1C2C5DC8),
      "audio": (0xD8, 0xBC85E701)}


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


def vm_filter(index, length, regs, code, start=0):
    b = Bits()
    vm_num(b, index)
    vm_num(b, start)
    vm_num(b, length)
    b.put(sum(1 << r for r in regs), 7)
    for r in sorted(regs):
        vm_num(b, regs[r])
    vm_num(b, len(code))
    for c in code:
        b.put(c, 8)
    d = b.data() + b"\0"
    fl = 0x80 | 0x20 | 0x10
    if len(d) <= 6:
        return ("vm", bytes([fl | (len(d) - 1)]) + d)
    if len(d) < 263:
        return ("vm", bytes([fl | 6, len(d) - 7]) + d)
    return ("vm", bytes([fl | 7]) + b16(len(d)) + d)


LZ_OPS3 = [("lit", b"abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
           ("match", 3, 10), ("match", 40, 20), ("lit", b"-"), ("short", 7),
           ("old", 2, 6), ("rep",), ("match", 70, 33), ("old", 1, 4),
           ("lit", b"tail"), ("match", 1, 100)]


@seed("rar.valid__stored-unicode-exttime-symlink")
def _():
    uni = b"_a_.txt\0" + b"\x04\x4b\x44\x61\xac\x20\x02"
    ext = p16(0xFB88) + b"\x11\x22\x33" + p32(DOS_TIME) + b"\x01\x02\x03"
    ext += p32(DOS_TIME) + p32(DOS_TIME)
    return (RAR_SIG + rar_main()
            + rar_file(b"CMT", b"archive comment", typ=0x7A)
            + rar_file(uni, b"unicode name", flags=0x200 | 0x1000, tail=ext)
            + rar_file(b"utf8-\xc3\xa9", b"utf8 name", flags=0x200)
            + rar_file(b"large.bin", b"64-bit sizes", high=(0, 0))
            + rar_file(b"link", b"large.bin", attr=0o120777)
            + rar_file(b"win\\dir", flags=0xE0, host=2, attr=0x10)
            + rar_file(b"win\\dir\\ro.txt", b"dos", host=2, attr=0x21)
            + RAR_END)


@seed("rar.valid__lz-huffman-all-match-kinds")
def _():
    ops = LZ_OPS3 + [("end",)]
    plain = lz_sim(ops)
    return (RAR_SIG + rar_main()
            + rar_file(b"lz.txt", plain, rar3_lz(ops), 0x33)
            + rar_file(b"lz2.txt", plain, rar3_lz(ops), 0x35) + RAR_END)


@seed("rar.valid__ppmd-block")
def _():
    body = bytes([0x80 | 0x20 | 5, 0]) + ppmd_one(0x41)
    return (RAR_SIG + rar_main() + rar_file(b"ppmd.txt", b"A", body, 0x35)
            + rar_file(b"after.txt", b"stored after ppmd") + RAR_END)


@seed("rar.valid__vm-filters-delta-e8-rgb-audio")
def _():
    wave = bytes((i * 3 + (i % 2) * 90) & 255 for i in range(64))
    ops = [vm_filter(0, 64, {0: 2}, vm_code(*VM["delta"])),
           ("lit", delta_encode(wave, 2))]
    plain = wave
    for k, (name, e9) in enumerate((("e8", False), ("e8e9", True))):
        ops += [vm_filter(k + 2, len(X86), {}, vm_code(*VM[name])),
                ("lit", e8_encode(X86, len(plain), e9))]
        plain += X86
    ops += [vm_filter(4, 48, {0: 12, 1: 0}, vm_code(*VM["rgb"])), ("lit", b"\0" * 48),
            vm_filter(5, 40, {0: 2}, vm_code(*VM["audio"])), ("lit", b"\0" * 40),
            ("lit", b"unfiltered tail"), ("end",)]
    plain += b"\0" * 88 + b"unfiltered tail"
    return (RAR_SIG + rar_main() + rar_file(b"filters.bin", plain, rar3_lz(ops), 0x33)
            + RAR_END)


@seed("rar.boundary__zero-and-one-byte-files")
def _():
    return (RAR_SIG + rar_main()
            + rar_file(b"z", b"") + rar_file(b"o", b"1")
            + rar_file(b"", b"no name")
            + rar_file(b"zero-lz", b"", b"", 0x33)
            + rar_file(b"n" * 1023, b"long name")
            + rar_file(b"t", b"t", flags=0x1000, tail=p16(0x8000))
            + rar_block(0x7B, 0))


@seed("rar.boundary__ppmd-maximum-order-with-escape")
def _():
    top = bytes([0x80 | 0x40 | 0x20 | 0x1F, 0, 0x02]) + ppmd_one(0x42)
    low = bytes([0x80 | 0x20 | 0x01, 0]) + ppmd_one(0x43)
    one = bytes([0x80 | 0x20 | 0x00, 0]) + ppmd_one(0x44)
    return (RAR_SIG + rar_main() + rar_file(b"order64", b"B", top, 0x35)
            + rar_file(b"order2", b"C", low, 0x35)
            + rar_file(b"order1", b"D", one, 0x35) + RAR_END)


@seed("rar.semantic__size-crc-split-password-conflicts")
def _():
    return (RAR_SIG + rar_main()
            + rar_file(b"crc.txt", b"wrong file crc", crcv=0x11223344)
            + rar_file(b"short.txt", TEXT[:64], unp=16)
            + rar_file(b"split.txt", b"claims next volume", flags=0x02)
            + rar_file(b"split.txt", b"claims previous volume", flags=0x01)
            + rar_file(b"dir", b"directory with data", flags=0xE0, attr=0o40755)
            + rar_file(b"enc.txt", b"not really encrypted", flags=0x404,
                       tail=noise("rarsalt", 8)) + RAR_END)


@seed("rar.malformed__vm-filter-bad-xor-byte")
def _():
    code = bytearray(vm_code(*VM["delta"]))
    code[0] ^= 0x55
    ops = [("lit", b"before filter "), vm_filter(0, 32, {0: 33}, bytes(code)),
           ("lit", b"x" * 32), ("end",)]
    return (RAR_SIG + rar_main()
            + rar_file(b"method.bin", b"illegal method", method=0x3F)
            + rar_file(b"bad.bin", lz_sim(ops), rar3_lz(ops), 0x33)
            + rar_block(0x10, 0) + RAR_END)


@seed("rar.truncated__lz-data-cut")
def _():
    ops = LZ_OPS3 + [("lit", noise("rar-cut", 80)), ("end",)]
    a = (RAR_SIG + rar_main() + rar_file(b"ok.txt", b"complete")
         + rar_file(b"cut.bin", lz_sim(ops), rar3_lz(ops), 0x33))
    return a[:-60]


@seed("rar.oversized__high-size-words-lz")
def _():
    ops = LZ_OPS3 + [("match", 1, 200)] * 4
    return (RAR_SIG + rar_main()
            + rar_file(b"huge.bin", lz_sim(ops), rar3_lz(ops), 0x33,
                       high=(0x1000, 0x3FFFFFFF), unp=0xFFFFFFFF, pack=0xFFFFFFF0)
            + RAR_END)


# -------------------------------------------------------------------- RAR 5

RAR5_SIG = b"Rar!\x1a\x07\x01\x00"


def vint(v, pad=0):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
            continue
        if pad:
            out.append(b | 0x80)
            out += b"\x80" * (pad - 1) + b"\x00"
        else:
            out.append(b)
        return bytes(out)


def r5_block(typ, body=b"", extra=b"", data=None, flags=0, dsize=None, pad=0):
    if extra:
        flags |= 1
    if data is not None:
        flags |= 2
    f = vint(typ, pad) + vint(flags, pad)
    if extra:
        f += vint(len(extra), pad)
    if data is not None:
        f += vint(len(data) if dsize is None else dsize, pad)
    f += body + extra
    h = vint(len(f)) + f
    return p32(crc(h)) + h + (data or b"")


def r5_main(flags=0, extra=b""):
    return r5_block(1, vint(flags), extra)


R5_END = r5_block(5, vint(0))


def r5_extra(typ, d):
    f = vint(typ) + d
    return vint(len(f)) + f


def r5_file(name, plain=b"", packed=None, method=0, dic=0, solid=False, extra=b"",
            unp=None, crcv=None, attr=0o100644, fflags=6, typ=2, flags=0,
            dsize=None, pad=0):
    packed = plain if packed is None else packed
    body = vint(fflags, pad) + vint(len(plain) if unp is None else unp, pad)
    body += vint(attr, pad)
    if fflags & 2:
        body += p32(NOW)
    if fflags & 4:
        body += p32(crc(plain) if crcv is None else crcv)
    body += vint((0x40 if solid else 0) | (method << 7) | (dic << 10), pad)
    body += vint(1, pad) + vint(len(name), pad) + name
    data = None if fflags & 1 else packed
    return r5_block(typ, body, extra, data, flags, dsize, pad)


def r5_lz(blocks, reuse=False, fix=0):
    """Encode lists of operations as RAR5 blocks, optionally sharing tables."""
    syms = [lz_syms(b, True) for b in blocks]
    shared = tables_for(sum(syms, []), SIZES5)
    out = b""
    for i, s in enumerate(syms):
        tabs = shared if reuse else tables_for(s, SIZES5)
        has = not (reuse and i)
        b = Bits()
        if has:
            put_tables(b, tabs)
        put_syms(b, s, tabs)
        d = b.data()
        nb = 1 if len(d) < 256 else 2
        last = i == len(syms) - 1
        fl = ((b.n - 1) & 7) | ((nb - 1) << 3) | (last << 6) | (has << 7)
        size = len(d).to_bytes(nb, "little")
        ck = 0x5A ^ fl
        for x in size:
            ck ^= x
        if last:
            ck ^= fix
        out += bytes([fl, ck]) + size + d
    return out


def blake2sp(d):
    leaves = b""
    for i in range(8):
        lane = b"".join(d[o:o + 64] for o in range(i * 64, len(d), 512))
        leaves += hashlib.blake2s(lane, fanout=8, depth=2, inner_size=32,
                                  node_offset=i, node_depth=0,
                                  last_node=i == 7).digest()
    return hashlib.blake2s(leaves, fanout=8, depth=2, inner_size=32, node_offset=0,
                           node_depth=1, last_node=True).digest()


def r5_redir(kind, target, flags=0):
    return r5_extra(5, vint(kind) + vint(flags) + vint(len(target)) + target)


LZ_OPS5 = [("lit", b"RAR5 abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUV"),
           ("match", 4, 12), ("match", 45, 30), ("old", 1, 5), ("rep",),
           ("lit", b"#"), ("match", 1, 300), ("match", 290, 40), ("old", 3, 9)]


@seed("rar5.valid__stored-all-extra-records")
def _():
    owner = r5_extra(6, vint(15) + vint(4) + b"user" + vint(5) + b"group"
                     + vint(1000) + vint(100))
    htime = r5_extra(3, vint(0x1F) + p32(NOW) * 3 + p32(1) + p32(2) + p32(3))
    wtime = r5_extra(3, vint(0x0E) + p64((NOW + 11644473600) * 10000000) * 3)
    hsh = r5_extra(2, vint(0) + blake2sp(TEXT))
    loc = r5_extra(1, vint(3) + vint(0) + vint(0))
    return (RAR5_SIG + r5_main(0, loc)
            + r5_file(b"CMT", b"comment\0", typ=3, fflags=4)
            + r5_file(b"dir", fflags=3, attr=0o40755, extra=owner)
            + r5_file(b"dir/f.txt", TEXT, extra=hsh + htime + owner)
            + r5_file(b"ver.txt", b"v2", extra=r5_extra(4, vint(0) + vint(2)) + wtime)
            + r5_file(b"sym", extra=r5_redir(1, b"dir/f.txt"), attr=0o120777)
            + r5_file(b"hard", extra=r5_redir(4, b"dir/f.txt"))
            + r5_file(b"copy", extra=r5_redir(5, b"dir/f.txt"))
            + R5_END)


@seed("rar5.valid__lz-matches-and-distance-cache")
def _():
    return (RAR5_SIG + r5_main()
            + r5_file(b"lz.txt", lz_sim(LZ_OPS5), r5_lz([LZ_OPS5]), 3) + R5_END)


@seed("rar5.valid__filters-delta-e8-e8e9-arm")
def _():
    wave = bytes((i * 5 + (i % 3) * 70) & 255 for i in range(96))
    ops = [("lit", b"head"), ("filter5", 0, 96, 0, 3), ("lit", delta_encode(wave, 3))]
    plain = b"head" + wave
    for typ in (1, 2):
        ops += [("filter5", 0, len(X86), typ, 0),
                ("lit", e8_encode(X86, len(plain), typ == 2))]
        plain += X86
    arm = enc = b""
    for i in range(16):
        arm += p32(0xEB000100 + i) + p32(0xE1A00000)
        enc += p32(0xEB000100 + i + (len(plain) + 8 * i) // 4) + p32(0xE1A00000)
    ops += [("filter5", 0, len(arm), 3, 0), ("lit", enc), ("lit", b"tail")]
    plain += arm + b"tail"
    return (RAR5_SIG + r5_main() + r5_file(b"filters.bin", plain, r5_lz([ops]), 5)
            + R5_END)


@seed("rar5.valid__solid-multi-block-shared-tables")
def _():
    a = [[("lit", TEXT[:60]), ("match", 45, 50)], [("lit", b"fox"), ("match", 10, 15)],
         [("match", 60, 70), ("lit", b"dog")]]
    p1 = lz_sim(sum(a, []))
    b = [[("match", len(p1), 40), ("lit", b"second")], [("match", 6, 18), ("old", 1, 8)]]
    p2 = lz_sim(sum(b, []), p1)
    return (RAR5_SIG + r5_main(4)
            + r5_file(b"s1.txt", p1, r5_lz(a, reuse=True), 3)
            + r5_file(b"s2.txt", p2, r5_lz(b), 3, solid=True) + R5_END)


@seed("rar5.boundary__padded-vints-and-name-limit")
def _():
    return (RAR5_SIG + r5_main()
            + r5_file(b"p", b"", pad=2) + r5_file(b"q", b"1", pad=5)
            + r5_file(b"m" * 2047, b"max - 1") + r5_file(b"m" * 2048, b"max")
            + r5_file(b"m" * 2049, b"max + 1") + R5_END)


@seed("rar5.boundary__filter-minimum-length-and-32-channels")
def _():
    ops = [("filter5", 0, 4, 1, 0), ("lit", b"\xe8\0\0\0"),
           ("filter5", 0, 4, 0, 32), ("lit", delta_encode(b"wxyz", 32)),
           ("filter5", 0, 5, 2, 0), ("lit", b"\xe9\xff\xff\xff\xff"),
           ("lit", b"."), ("filter5", 0, 3, 3, 0), ("lit", b"abc")]
    return (RAR5_SIG + r5_main()
            + r5_file(b"one", b"Z", r5_lz([[("lit", b"Z")]]), 1)
            + r5_file(b"minfilter", lz_sim(ops), r5_lz([ops]), 3, fflags=2) + R5_END)


@seed("rar5.semantic__wrong-hashes-and-conflicting-flags")
def _():
    crypt = r5_extra(1, vint(0) + vint(1) + b"\x0f" + noise("r5crypt", 44))
    return (RAR5_SIG + r5_main(3) [:0] + r5_main()
            + r5_file(b"crc", b"bad crc32", crcv=0xCAFEBABE)
            + r5_file(b"blake", b"bad blake2sp",
                      extra=r5_extra(2, vint(0) + noise("r5hash", 32)))
            + r5_file(b"self", b"link with data", extra=r5_redir(4, b"self"))
            + r5_file(b"short", b"stored is longer than declared", unp=4)
            + r5_file(b"solid-first", lz_sim(LZ_OPS5), r5_lz([LZ_OPS5]), 3, solid=True)
            + r5_file(b"enc", b"plain but marked encrypted", extra=crypt) + R5_END)


@seed("rar5.malformed__bad-block-checksum-and-filter-type")
def _():
    ops = [("lit", b"some literals"), ("filter5", 0, 16, 7, 0), ("lit", b"y" * 16)]
    blocks = [[("lit", TEXT[:40])], [("lit", b"second block")]]
    return (RAR5_SIG + r5_main()
            + r5_file(b"extra", b"e", extra=r5_extra(0x55, b"??") + b"\x7f\x02")
            + r5_file(b"filter7", lz_sim(ops), r5_lz([ops]), 3)
            + r5_file(b"cksum", lz_sim(sum(blocks, [])), r5_lz(blocks, fix=0xFF), 3)
            + R5_END)


@seed("rar5.truncated__second-block-cut")
def _():
    blocks = [LZ_OPS5, [("lit", noise("r5cut", 120))]]
    a = (RAR5_SIG + r5_main()
         + r5_file(b"cut.bin", lz_sim(sum(blocks, [])), r5_lz(blocks), 3))
    return a[:-70]


@seed("rar5.oversized__huge-unpacked-and-data-size")
def _():
    blocks = [LZ_OPS5, [("match", 1, 2000)] * 6]
    return (RAR5_SIG + r5_main()
            + r5_file(b"huge", lz_sim(sum(blocks, [])), r5_lz(blocks), 5, dic=5,
                      unp=(1 << 62) + 7, dsize=1 << 40) + R5_END)


# ---------------------------------------------------------------------- xar

class Xar:
    LEN = {"sha1": 20, "md5": 16, "none": 0}
    MIME = {"raw": "application/octet-stream", "gzip": "application/x-gzip",
            "bzip2": "application/x-bzip2", "lzma": "application/x-lzma",
            "xz": "application/x-xz"}

    def __init__(self, alg="sha1"):
        self.alg = alg
        self.heap = b""
        self.xml = ""

    def digest(self, d):
        return hashlib.new(self.alg, d).hexdigest()

    def data(self, plain, enc="raw", tag="data", attrs="", pre="", length=None,
             size=None, offset=None, sums=None):
        comp = {"raw": lambda d: d, "gzip": lambda d: zlib.compress(d, 9),
                "bzip2": bz2.compress, "lzma": lzma_alone, "xz": xz}[enc](plain)
        off = self.LEN[self.alg] + len(self.heap) if offset is None else offset
        self.heap += comp
        x = "<%s%s>%s<length>%d</length><offset>%d</offset><size>%d</size>" % (
            tag, attrs, pre, len(comp) if length is None else length, off,
            len(plain) if size is None else size)
        x += '<encoding style="%s"/>' % self.MIME[enc]
        if self.alg != "none":
            a, e = sums or (self.digest(comp), self.digest(plain))
            x += '<archived-checksum style="%s">%s</archived-checksum>' % (self.alg, a)
            x += '<extracted-checksum style="%s">%s</extracted-checksum>' % (self.alg, e)
        return x + "</%s>" % tag

    def file(self, i, name, inner="", typ="file", mode="0644", meta=None):
        if meta is None:
            meta = ("<uid>1000</uid><user>user</user><gid>100</gid><group>group</group>"
                    "<ctime>2020-01-02T03:04:05Z</ctime><mtime>2020-01-02T03:04:05Z"
                    "</mtime><atime>2020-01-02T03:04:05Z</atime>")
        t = typ if typ.startswith("<") else "<type>%s</type>" % typ
        n = name if name.startswith("<") else "<name>%s</name>" % name
        return '<file id="%d">%s<mode>%s</mode>%s%s%s</file>' % (
            i, n, mode, t, meta, inner)

    def finish(self, toc=None, usize=None, bad_sum=False):
        if toc is None:
            c = ""
            if self.alg != "none":
                c = ('<checksum style="%s"><offset>0</offset><size>%d</size></checksum>'
                     % (self.alg, self.LEN[self.alg]))
            toc = ('<?xml version="1.0" encoding="UTF-8"?>\n<xar><toc>'
                   "<creation-time>2020-01-02T03:04:05</creation-time>"
                   + c + self.xml + "</toc></xar>\n")
        raw = toc.encode()
        comp = zlib.compress(raw, 9)
        ck = b"" if self.alg == "none" else hashlib.new(self.alg, comp).digest()
        if bad_sum:
            ck = bytes(x ^ 0xFF for x in ck)
        return (b"xar!" + b16(28) + b16(1) + b64(len(comp))
                + b64(len(raw) if usize is None else usize)
                + b32({"none": 0, "sha1": 1, "md5": 2}[self.alg]) + comp + ck + self.heap)


@seed("xar.valid__sha1-nested-gzip-bzip2")
def _():
    x = Xar()
    a = x.file(2, "a.txt", x.data(TEXT, "gzip"))
    b = x.file(3, "b.txt", x.data(TEXT, "bzip2"))
    x.xml = x.file(1, "dir", a + b, "directory", "0755")
    return x.finish()


@seed("xar.valid__md5-lzma-xz")
def _():
    x = Xar("md5")
    x.xml = x.file(1, "l.txt", x.data(TEXT, "lzma")) + x.file(
        2, "x.txt", x.data(TEXT, "xz"))
    return x.finish()


@seed("xar.valid__links-devices-flags-base64-name")
def _():
    x = Xar()
    n64 = base64.b64encode("n\u00e4me.txt".encode()).decode()
    flags = ("<flags><UserNoDump/><UserImmutable/><SystemArchived/></flags>"
             "<ext2><NoDump/><Immutable/><AppendOnly/></ext2>")
    x.xml = x.file(1, '<name enctype="base64">%s</name>' % n64,
                   x.data(b"hard link body", "gzip") + flags,
                   '<type link="original">hardlink</type>')
    x.xml += x.file(2, "hard", "", '<type link="1">hardlink</type>')
    x.xml += x.file(3, "sym", '<link type="file">hard</link>', "symlink", "0777")
    dev = "<device><major>8</major><minor>1</minor></device>"
    x.xml += x.file(4, "blk", dev, "block special")
    x.xml += x.file(5, "chr", dev, "character special")
    x.xml += x.file(6, "pipe", "", "fifo") + x.file(7, "sock", "", "socket")
    return x.finish()


@seed("xar.valid__no-checksum-extended-attributes")
def _():
    x = Xar("none")
    e1 = x.data(b"attribute value", "gzip", "ea", ' id="1"', "<name>user.one</name>")
    e2 = x.data(b"raw attr", "raw", "ea", ' id="2"', "<name>user.two</name>")
    x.xml = x.file(1, "with-ea.txt", e1 + e2 + x.data(b"octet stream data"))
    return x.finish()


@seed("xar.boundary__empty-data-and-maximum-ids")
def _():
    x = Xar()
    meta = ("<uid>%d</uid><gid>%d</gid><mtime>%s</mtime><inode>%d</inode>"
            "<deviceno>0</deviceno>")
    x.xml = x.file(0, "zero", x.data(b"", "raw"), mode="0",
                   meta=meta % (0, 0, "1970-01-01T00:00:00Z", 0))
    x.xml += x.file(1, "zero-gz", x.data(b"", "gzip"), mode="07777",
                    meta=meta % (2 ** 32 - 1, 2 ** 31, "2038-01-19T03:14:08Z", 2 ** 63 - 1))
    x.xml += x.file(2 ** 31 - 1, "one", x.data(b"1", "bzip2"), mode="0177777",
                    meta=meta % (2 ** 31 - 1, 2 ** 32, "9999-12-31T23:59:59Z", 2 ** 64 - 1))
    return x.finish()


@seed("xar.boundary__directory-nesting-256-elements")
def _():
    x = Xar("none")
    depth = 253
    x.xml = "".join('<file id="%d"><name>d</name><type>directory</type>' % i
                    for i in range(1, depth + 1)) + "</file>" * depth
    return x.finish()


@seed("xar.semantic__checksum-size-overlap-conflicts")
def _():
    x = Xar()
    zero = "00" * 20
    x.xml = x.file(1, "badsum", x.data(TEXT, "gzip", sums=(zero, zero)))
    x.xml += x.file(2, "smaller", x.data(TEXT, "gzip", size=10))
    x.xml += x.file(3, "overlap", x.data(b"overlapping data", offset=20))
    x.xml += x.file(3, "dup-id", "", '<type link="99">hardlink</type>')
    x.xml += x.file(4, "dir-data", x.data(b"data in directory"), "directory")
    return x.finish(bad_sum=True)


@seed("xar.malformed__illegal-values-and-crossed-tags")
def _():
    x = Xar()
    x.xml = x.file(1, '<name enctype="base64">@@=A*</name>',
                   x.data(b"data", "gzip").replace("x-gzip", "x-unknown"), mode="09x8",
                   meta="<uid>-5</uid><mtime>2020-13-45T99:99Z</mtime><gid>abc</gid>")
    x.xml += x.file(2, "good", x.data(TEXT, "gzip"))
    x.xml += "<file id='3'><name>crossed<data></name></data><type>file</file>"
    return x.finish()


@seed("xar.truncated__heap-cut-in-bzip2-data")
def _():
    x = Xar()
    x.xml = x.file(1, "ok", x.data(TEXT, "gzip"))
    x.xml += x.file(2, "cut", x.data(noise("xarcut", 400), "bzip2"))
    return x.finish()[:-250]


@seed("xar.oversized__maximum-length-and-size")
def _():
    x = Xar()
    top = 2 ** 63 - 1
    x.xml = x.file(1, "huge-gz", x.data(TEXT, "gzip", size=top, length=2 ** 40))
    x.xml += x.file(2, "huge-raw", x.data(b"tiny", length=top, size=top))
    x.xml += x.file(3, "far", x.data(b"far", offset=2 ** 62))
    return x.finish()


# ----------------------------------------------------------------- ISO 9660

SEC = 2048
ISO_DATE = bytes([120, 1, 2, 3, 4, 5, 0])
ROOT = 20


def both16(v): return p16(v) + b16(v)
def both32(v): return p32(v) + b32(v)


def dirrec(name, lba, size, flags=0, su=b""):
    pad = b"" if len(name) % 2 else b"\0"
    tail = bytes([len(name)]) + name + pad + su
    if len(tail) % 2 == 0:
        tail += b"\0"
    n = 32 + len(tail)
    if n > 255:
        raise ValueError("directory record too long")
    return (bytes([n, 0]) + both32(lba) + both32(size) + ISO_DATE
            + bytes([flags, 0, 0]) + both16(1) + tail)


def dots(lba, parent, su=b"", size=SEC):
    return dirrec(b"\0", lba, size, 2, su) + dirrec(b"\1", parent, SEC, 2)


def voldesc(typ, total, root=ROOT, esc=b""):
    b = bytearray(SEC)
    b[0:7] = bytes([typ]) + b"CD001\x01"
    b[8:72] = b"LINUX".ljust(32) + b"SEED".ljust(32)
    b[80:88] = both32(total)
    b[88:88 + len(esc)] = esc
    b[120:132] = both16(1) + both16(1) + both16(SEC)
    b[132:140] = both32(10)
    b[140:144] = p32(19)
    b[148:152] = b32(19)
    b[156:190] = dirrec(b"\0", root, SEC, 2)
    b[190:813] = b" " * 623
    b[813:881] = (b"2020010203040500\0") * 2 + (b"0" * 16 + b"\0") * 2
    b[881] = 1
    return bytes(b)


ISO_TERM = b"\xffCD001\x01"


def iso(sectors, total, claim=None, vds=()):
    img = bytearray(total * SEC)
    allv = [voldesc(1, claim or total)] + list(vds) + [ISO_TERM]
    layout = {16 + i: v for i, v in enumerate(allv)}
    layout[19] = b"\x01\x00" + p32(ROOT) + p16(1) + b"\0\0"
    layout.update(sectors)
    for lba, d in layout.items():
        if (lba * SEC + len(d)) > len(img):
            raise ValueError("image too small")
        img[lba * SEC:lba * SEC + len(d)] = d
    return bytes(img)


def su(sig, d, ver=1):
    return sig + bytes([len(d) + 4, ver]) + d


SP = su(b"SP", b"\xbe\xef\x00")


def PX(mode, ino=1, nlink=1):
    return su(b"PX", both32(mode) + both32(nlink) + both32(1000) + both32(100)
              + both32(ino))


def NM(name, flags=0):
    return su(b"NM", bytes([flags]) + name)


def CE(lba, off, size):
    return su(b"CE", both32(lba) + both32(off) + both32(size))


ER = su(b"ER", bytes([10, 9, 6, 1]) + b"RRIP_1991A" + b"ROCKRIDGE" + b"SOURCE")


def ZF(size, log2=15, hdr=4):
    return su(b"ZF", b"pz" + bytes([hdr, log2]) + both32(size))


def zisofs(blocks, size, log2=15):
    ptr = 16 + 4 * (len(blocks) + 1)
    ptrs, body = p32(ptr), b""
    for b in blocks:
        body += b
        ptrs += p32(ptr + len(body))
    return (b"\x37\xe4\x53\x96\xc9\xdb\xd6\x07" + p32(size)
            + bytes([4, log2, 0, 0]) + ptrs + body)


@seed("iso9660.valid__multi-extent-and-subdirectory")
def _():
    part1 = (TEXT * 8)[:SEC]
    root = (dots(ROOT, ROOT) + dirrec(b"BIG.TXT;1", 22, SEC, 0x80)
            + dirrec(b"BIG.TXT;1", 23, 100, 0) + dirrec(b"HIDDEN.;1", 24, 6, 1)
            + dirrec(b"SUB", 21, SEC, 2))
    sub = dots(21, ROOT) + dirrec(b"FILE.TXT;2", 24, 6)
    return iso({ROOT: root, 21: sub, 22: part1, 23: TEXT[:100], 24: b"hello\n"}, 25)


@seed("iso9660.valid__rock-ridge-continuation-symlink-device")
def _():
    long_tf = su(b"TF", b"\x8e" + b"2020010203040500\0" * 3)
    tf = su(b"TF", b"\x0f" + ISO_DATE * 4)
    ce = NM(b"-continued-name.txt") + long_tf
    ce_off = len(ER)
    sl = su(b"SL", b"\x00" + b"\x08\x00" + b"\x04\x00" + b"\x02\x00"
            + b"\x01\x03tar" + b"\x00\x03get")
    root = dots(ROOT, ROOT, SP + PX(0o40755, 1, 2) + CE(21, 0, len(ER)))
    root += dirrec(b"DEV.;1", 0, 0, 0, PX(0o20666, 2) + NM(b"null")
                   + su(b"PN", both32(1) + both32(3)))
    root += dirrec(b"FILE.;1", 22, 12, 0, PX(0o100644, 3, 2) + NM(b"rr", 1)
                   + CE(21, ce_off, len(ce)))
    root += dirrec(b"HARD.;1", 22, 12, 0, PX(0o100644, 3, 2) + NM(b"hardlink") + tf)
    root += dirrec(b"LINK.;1", 0, 0, 0, PX(0o120777, 4) + NM(b"symlink") + sl)
    return iso({ROOT: root, 21: ER + ce, 22: b"rock ridge!\n"}, 23)


@seed("iso9660.valid__joliet-unicode-names")
def _():
    def u(s):
        return s.encode("utf-16-be")
    svd = voldesc(2, 24, 21, b"%/E")
    root = dots(ROOT, ROOT) + dirrec(b"FILE.TXT;1", 23, 7)
    jroot = (dots(21, 21) + dirrec(u("long joliet n\u00e4me.txt;1"), 23, 7)
             + dirrec(u("\u65e5\u672c"), 22, SEC, 2))
    jsub = dots(22, 21) + dirrec(u("\U0001f600.bin"), 23, 7)
    return iso({ROOT: root, 21: jroot, 22: jsub, 23: b"joliet\n"}, 24, vds=[svd])


@seed("iso9660.valid__zisofs-with-sparse-block")
def _():
    plain = (TEXT * 130)[:32768]
    z = zisofs([zlib.compress(plain, 9), b"", zlib.compress(b"last block", 9)],
               65536 + 10)
    boot = b"\x00CD001\x01" + b"EL TORITO SPECIFICATION".ljust(64, b"\0") + p32(22)
    root = dots(ROOT, ROOT, SP + PX(0o40755, 1, 2))
    root += dirrec(b"Z.TXT;1", 21, len(z), 0,
                   PX(0o100644, 2) + NM(b"z.txt") + ZF(65536 + 10))
    root += dirrec(b"PLAIN.;1", 22, 5, 0, PX(0o100600, 3) + NM(b"plain"))
    return iso({ROOT: root, 21: z, 22: b"plain"}, 23, vds=[boot])


@seed("iso9660.boundary__directory-fills-sector-exactly")
def _():
    root = dots(ROOT, ROOT)
    i = 0
    while len(root) + 44 <= SEC:
        root += dirrec(b"F%04d.TXT;1" % i, 0 if i % 2 else 20, 0)
        i += 1
    if len(root) != SEC:
        raise ValueError("directory does not fill the sector")
    return iso({ROOT: root}, 21)


@seed("iso9660.boundary__continuation-ends-at-block-edge")
def _():
    ce = NM(b"a" * 250, 1) + NM(b"b" * 250, 1) + NM(b"", 1) + NM(b"c")
    root = dots(ROOT, ROOT, SP + PX(0o40755, 1, 2))
    root += dirrec(b"A.;1", 22, 1, 0, PX(0o100644, 2) + CE(21, SEC - len(ce), len(ce)))
    root += dirrec(b"B.;1", 22, SEC, 0, PX(0o100644, 3, 0xFFFFFFFF)
                   + su(b"SL", b"\0") + NM(b""))
    return iso({ROOT: root, 21: b"\0" * (SEC - len(ce)) + ce, 22: b"!" * SEC}, 23)


@seed("iso9660.semantic__relocation-loop-and-endian-mismatch")
def _():
    rec = bytearray(dirrec(b"ENDIAN.;1", 22, 8))
    rec[6:10] = b32(9999)
    rec[14:18] = b32(1)
    root = dots(ROOT, ROOT, SP + PX(0o40755, 1, 2)) + bytes(rec)
    root += dirrec(b"MOVED", 21, SEC, 2, PX(0o40755, 4, 2) + NM(b"rr_moved")
                   + su(b"RE", b""))
    root += dirrec(b"TYPE.;1", 22, 8, 0, PX(0o40755, 5) + NM(b"dir-as-file"))
    moved = dots(21, ROOT, su(b"PL", both32(21)))
    moved += dirrec(b"LOOP.;1", 22, 8, 0, PX(0o40755, 6, 2) + NM(b"loop")
                    + su(b"CL", both32(21)))
    return iso({ROOT: root, 21: moved, 22: b"8 bytes."}, 23)


@seed("iso9660.malformed__susp-lengths-and-zisofs-magic")
def _():
    root = dots(ROOT, ROOT, SP + PX(0o40755, 1, 2))
    root += dirrec(b"SHORTPX.;1", 21, 4, 0, su(b"PX", both32(0o100644)) + NM(b"px"))
    root += dirrec(b"SL.;1", 0, 0, 0, PX(0o120777, 2)
                   + su(b"SL", b"\0\x40\x7fab") + su(b"TF", b"\xff\x01"))
    root += dirrec(b"ZF.;1", 22, 64, 0, PX(0o100644, 3) + ZF(4096, 40, 1))
    root += dirrec(b"LEN0.;1", 21, 4, 0, PX(0o100644, 4) + b"NM\x00\x01\x00zero")
    root += b"\x21\x00" + both32(21) + both32(4) + ISO_DATE + b"\0" * 8
    bad = b"\x37\xe4\x53\x96\xc9\xdb\xd6\x08" + b"\xff" * 56
    return iso({ROOT: root, 21: b"data", 22: bad}, 23)


@seed("iso9660.truncated__zisofs-data-cut")
def _():
    z = zisofs([zlib.compress(noise("isocut", 1500), 9)], 1500)
    root = dots(ROOT, ROOT, SP + PX(0o40755, 1, 2))
    root += dirrec(b"OK.;1", 21, 3, 0, PX(0o100644, 2) + NM(b"ok"))
    root += dirrec(b"Z.;1", 22, len(z), 0, PX(0o100644, 3) + NM(b"z") + ZF(1500))
    return iso({ROOT: root, 21: b"ok\n", 22: z}, 23)[:22 * SEC + 700]


@seed("iso9660.oversized__gigabyte-extents-and-zisofs-size")
def _():
    z = zisofs([zlib.compress(TEXT, 9)], 0xFFFFFFF0, 17)
    root = dots(ROOT, ROOT, SP + PX(0o40755, 1, 2))
    root += dirrec(b"Z.;1", 21, 0x7FFFFFFF, 0, PX(0o100644, 2) + NM(b"z")
                   + ZF(0xFFFFFFF0, 17))
    root += dirrec(b"HUGE.;1", 22, 0xFFFFFFFF, 0, PX(0o100644, 3) + NM(b"huge"))
    root += dirrec(b"FAR", 0x00FFFFF0, 0x00100000, 2, PX(0o40755, 4) + NM(b"far"))
    return iso({ROOT: root, 21: z, 22: b"small"}, 23, claim=0x7FFFFFFF)


# --------------------------------------------------------------------- main

def main():
    if len(sys.argv) != 2:
        print("usage: %s OUTPUT_DIRECTORY" % sys.argv[0], file=sys.stderr)
        return 2
    written = 0
    for name, fn in SEEDS:
        try:
            data = bytes(fn())
            if len(data) >= 65536:
                raise ValueError("seed is too large: %d bytes" % len(data))
            with open(os.path.join(sys.argv[1], name), "wb") as f:
                f.write(data)
            written += 1
        except Exception as e:
            print("%s: %s: %s" % (name, type(e).__name__, e), file=sys.stderr)
    print("wrote %d of %d seeds" % (written, len(SEEDS)))
    return 0 if written else 1


if __name__ == "__main__":
    sys.exit(main())
```