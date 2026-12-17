```python
#!/usr/bin/env python3
"""Generate libarchive fuzzing seeds: zip, 7zip, rar, rar5, xar, iso9660."""
import base64
import bz2
import hashlib
import hmac
import lzma
import os
import struct
import sys
import zlib

SEEDS = []
M32 = 0xFFFFFFFF
T0 = 1704164645  # fixed timestamp


def seed(name):
    def deco(fn):
        SEEDS.append((name, fn))
        return fn
    return deco


def p16(v):
    return struct.pack("<H", v & 0xFFFF)


def p32(v):
    return struct.pack("<I", v & M32)


def p64(v):
    return struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF)


def crc32(b):
    return zlib.crc32(bytes(b)) & M32


def noise(n, tag=b"n"):
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(tag + p32(i)).digest()
        i += 1
    return out[:n]


TEXT = b"The quick brown fox jumps over the lazy dog. " * 6
HELLO = b"hello, libarchive\n"


def x86_sample(n=8):
    out = bytearray(b"\x55\x89\xe5")
    for i in range(n):
        out += b"\xe8" + p32(0x100 + i * 16) + b"\x90\x83\xc4\x10"
        if i % 3 == 1:
            out += b"\xe9" + p32(0x40 + i) + b"\x90\x90"
        if i % 3 == 2:
            out += b"\x0f\x84" + p32(0x20 + i) + b"\x31\xc0"
    return bytes(out + b"\xc9\xc3" + b"\x90" * 8)


# ------------------------------------------------------------------ AES

def _make_sbox():
    def rotl(x, n):
        return ((x << n) | (x >> (8 - n))) & 0xFF
    s = [0] * 256
    p = q = 1
    while True:
        p = (p ^ (p << 1) ^ (0x1B if p & 0x80 else 0)) & 0xFF
        q = (q ^ (q << 1)) & 0xFF
        q = (q ^ (q << 2)) & 0xFF
        q = (q ^ (q << 4)) & 0xFF
        if q & 0x80:
            q ^= 0x09
        s[p] = q ^ rotl(q, 1) ^ rotl(q, 2) ^ rotl(q, 3) ^ rotl(q, 4) ^ 0x63
        if p == 1:
            break
    s[0] = 0x63
    return s


SBOX = _make_sbox()


def xtime(a):
    return ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 0xFF


def aes_expand(key):
    nk = len(key) // 4
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nk + 7)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = [SBOX[x] for x in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = xtime(rcon)
        elif nk > 6 and i % nk == 4:
            t = [SBOX[x] for x in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    return [sum(w[i:i + 4], []) for i in range(0, len(w), 4)]


def aes_block(rk, block):
    s = [a ^ b for a, b in zip(block, rk[0])]
    for r in range(1, len(rk)):
        s = [SBOX[x] for x in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]
        if r != len(rk) - 1:
            n = []
            for c in range(0, 16, 4):
                a = s[c:c + 4]
                t = a[0] ^ a[1] ^ a[2] ^ a[3]
                n += [a[j] ^ t ^ xtime(a[j] ^ a[(j + 1) % 4]) for j in range(4)]
            s = n
        s = [a ^ b for a, b in zip(s, rk[r])]
    return bytes(s)


def winzip_aes(data, strength):
    klen = 8 + 8 * strength
    salt = noise(klen // 2, b"salt")
    dk = hashlib.pbkdf2_hmac("sha1", b"secret", salt, 1000, klen * 2 + 2)
    rk = aes_expand(dk[:klen])
    enc = bytearray()
    for i in range(0, len(data), 16):
        ks = aes_block(rk, (i // 16 + 1).to_bytes(16, "little"))
        enc += bytes(a ^ b for a, b in zip(data[i:i + 16], ks))
    mac = hmac.new(dk[klen:2 * klen], bytes(enc), "sha1").digest()[:10]
    return salt + dk[2 * klen:] + bytes(enc) + mac


# ------------------------------------------------------------------ ZIP

def _crc_table():
    t = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ (0xEDB88320 if c & 1 else 0)
        t.append(c)
    return t


CRCT = _crc_table()


def zipcrypto(data, check):
    k = [0x12345678, 0x23456789, 0x34567890]

    def upd(c):
        k[0] = CRCT[(k[0] ^ c) & 255] ^ (k[0] >> 8)
        k[1] = ((k[1] + (k[0] & 255)) * 134775813 + 1) & M32
        k[2] = CRCT[(k[2] ^ (k[1] >> 24)) & 255] ^ (k[2] >> 8)

    for c in b"secret":
        upd(c)
    out = bytearray()
    for c in noise(11, b"zc") + bytes([check]) + data:
        t = (k[2] | 2) & 0xFFFF
        out.append(c ^ (((t * (t ^ 1)) >> 8) & 255))
        upd(c)
    return bytes(out)


def deflate(d):
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(d) + c.flush()


def xtra(i, d):
    return p16(i) + p16(len(d)) + d


class ZE:
    """One ZIP entry; `local` overrides fields in the local header only."""

    def __init__(self, name, data=b"", method=0, payload=None, flags=0,
                 crc=None, csize=None, usize=None, lx=b"", cx=b"", made=0x031E,
                 need=20, mode=0o100644, desc=b"", comment=b"", offset=None,
                 local=None):
        self.name, self.method, self.flags = name, method, flags
        self.payload = data if payload is None else payload
        self.crc = crc32(data) if crc is None else crc
        self.csize = len(self.payload) if csize is None else csize
        self.usize = len(data) if usize is None else usize
        self.lx, self.cx, self.made, self.need = lx, cx, made, need
        self.attr = (mode << 16) | (0x10 if mode & 0o040000 else 0)
        self.desc, self.comment, self.offset = desc, comment, offset
        self.local = local or {}

    def head(self):
        def g(k):
            return self.local.get(k, getattr(self, k))
        return (b"PK\x03\x04" + p16(g("need")) + p16(g("flags")) +
                p16(g("method")) + p16(0x1883) + p16(0x5822) + p32(g("crc")) +
                p32(g("csize")) + p32(g("usize")) + p16(len(g("name"))) +
                p16(len(self.lx)) + g("name") + self.lx)

    def body(self):
        return self.head() + self.payload + self.desc

    def central(self, off):
        off = off if self.offset is None else self.offset
        return (b"PK\x01\x02" + p16(self.made) + p16(self.need) +
                p16(self.flags) + p16(self.method) + p16(0x1883) +
                p16(0x5822) + p32(self.crc) + p32(self.csize) +
                p32(self.usize) + p16(len(self.name)) + p16(len(self.cx)) +
                p16(len(self.comment)) + p16(0) + p16(0) + p32(self.attr) +
                p32(off) + self.name + self.cx + self.comment)


def eocd(n, size, off, comment=b""):
    return (b"PK\x05\x06" + p16(0) + p16(0) + p16(n) + p16(n) + p32(size) +
            p32(off) + p16(len(comment)) + comment)


def zip_build(entries, comment=b"", zip64=False, count=None):
    out, cd = b"", b""
    for e in entries:
        cd += e.central(len(out))
        out += e.body()
    off, n = len(out), len(entries) if count is None else count
    out += cd
    if zip64:
        pos = len(out)
        out += (b"PK\x06\x06" + p64(44) + p16(45) + p16(45) + p32(0) + p32(0) +
                p64(n) + p64(n) + p64(len(cd)) + p64(off))
        out += b"PK\x06\x07" + p32(0) + p64(pos) + p32(1)
        return out + eocd(0xFFFF, M32, M32, comment)
    return out + eocd(n, len(cd), off, comment)


def zip_lzma(d):
    a = lzma.compress(d, format=lzma.FORMAT_ALONE)
    return b"\x09\x14\x05\x00" + a[:5] + a[13:]


def aes_extra(strength, method, ver=2):
    return xtra(0x9901, p16(ver) + b"AE" + bytes([strength]) + p16(method))


@seed("zip.valid__unix-extras-symlink-dir")
def _():
    ux = xtra(0x7875, b"\x01\x04" + p32(1000) + b"\x04" + p32(1000))
    ut_l = xtra(0x5455, b"\x07" + p32(T0) + p32(T0 + 1) + p32(T0 + 2))
    ut_c = xtra(0x5455, b"\x07" + p32(T0))
    up = xtra(0x7075, b"\x01" + p32(crc32(b"caf_.txt")) + "café.txt".encode())
    old = xtra(0x5855, p32(T0) + p32(T0) + p16(1000) + p16(1000))
    return zip_build([
        ZE(b"dir/", mode=0o040755, lx=ut_l + ux, cx=ut_c + ux),
        ZE(b"dir/a.txt", TEXT, 8, deflate(TEXT), lx=ut_l + ux, cx=ut_c + ux,
           comment=b"entry comment"),
        ZE(b"dir/link", b"a.txt", mode=0o120777, lx=ut_l, cx=ut_c),
        ZE(b"caf_.txt", HELLO, lx=up, cx=up),
        ZE("\u00fc.txt".encode(), HELLO, flags=0x800, lx=old, cx=old),
    ], b"archive comment")


@seed("zip.valid__bzip2-lzma-xz-methods")
def _():
    return zip_build([
        ZE(b"b.bz2", TEXT, 12, bz2.compress(TEXT), need=46),
        ZE(b"l.lzma", TEXT, 14, zip_lzma(TEXT), flags=2, need=63),
        ZE(b"x.xz", TEXT, 95, lzma.compress(TEXT), need=63),
    ])


@seed("zip.valid__zip64-data-descriptor")
def _():
    c = deflate(TEXT)
    desc = b"PK\x07\x08" + p32(crc32(TEXT)) + p64(len(c)) + p64(len(TEXT))
    e = ZE(b"big.txt", TEXT, 8, c, flags=8, csize=M32, usize=M32, need=45,
           lx=xtra(1, p64(0) + p64(0)),
           cx=xtra(1, p64(len(TEXT)) + p64(len(c)) + p64(0)),
           offset=M32, desc=desc, local={"crc": 0})
    return zip_build([e, ZE(b"small", HELLO)], zip64=True)


@seed("zip.valid__zipcrypto-and-winzip-aes")
def _():
    c = deflate(TEXT)
    k = crc32(TEXT)
    ex1, ex3 = aes_extra(1, 0, 1), aes_extra(3, 8)
    return zip_build([
        ZE(b"pkware.txt", TEXT, 8, zipcrypto(c, k >> 24), flags=1),
        ZE(b"aes256.txt", TEXT, 99, winzip_aes(c, 3), flags=1, crc=0,
           lx=ex3, cx=ex3, need=51),
        ZE(b"aes128.txt", HELLO, 99, winzip_aes(HELLO, 1), flags=1,
           lx=ex1, cx=ex1, need=51),
    ])


@seed("zip.boundary__zip64-size-sentinels")
def _():
    n = len(HELLO)
    z = xtra(1, p64(n) + p64(n))
    return zip_build([
        ZE(b"", b""),
        ZE(b"one", b"1"),
        ZE(b"sentinel", HELLO, csize=M32, usize=M32, lx=z, cx=z, need=45),
        ZE(b"empty-deflate", b"", 8, deflate(b"")),
        ZE(b"below-sentinel", HELLO, usize=M32 - 1),
    ])


@seed("zip.boundary__aes-minimum-payload")
def _():
    full = winzip_aes(b"", 1)
    ex = aes_extra(1, 0)
    return zip_build([
        ZE(b"exact", b"", 99, full, flags=1, crc=0, lx=ex, cx=ex),
        ZE(b"plus-one", b"A", 99, winzip_aes(b"A", 1), flags=1, crc=0,
           lx=ex, cx=ex),
        ZE(b"minus-one", b"", 99, full[:-1], flags=1, crc=0, lx=ex, cx=ex),
    ])


@seed("zip.semantic__local-central-mismatch")
def _():
    c = deflate(TEXT)
    return zip_build([
        ZE(b"central-name", TEXT, 8, c,
           local={"name": b"local", "crc": 0x11111111, "usize": 5}),
        ZE(b"method-differs", TEXT, 8, c, local={"method": 0}),
        ZE(b"size-differs", HELLO, usize=3, crc=1,
           local={"csize": 7, "usize": 9}),
        ZE(b"dir-with-data/", HELLO, mode=0o040755),
    ])


@seed("zip.malformed__strong-encryption-header")
def _():
    inner = (p16(3) + p16(0x6610) + p16(256) + p16(1) + p16(32) +
             noise(32, b"erd") + p32(0) + p16(17) + noise(17, b"v") + p32(0))
    hdr = p16(16) + noise(16, b"iv") + p32(len(inner)) + inner
    ex = xtra(0x0017, p16(2) + p16(0x6610) + p16(256) + p16(1))
    return zip_build([
        ZE(b"strong", HELLO, 0, hdr + noise(32), flags=0x41, lx=ex, cx=ex,
           need=51),
        ZE(b"bad-extra", HELLO, lx=p16(0x5455) + p16(500) + b"\x07",
           cx=p16(0x7875) + p16(9) + b"\x01\x09"),
        ZE(b"bad-method", HELLO, 77),
    ])


@seed("zip.truncated__streamed-descriptors-cut")
def _():
    c = deflate(TEXT)
    xl = xtra(0x6C78, b"\x0f" + p16(0x031E) + p16(1) + p32(0o100755 << 16) +
              p16(3) + b"cmt")
    zero = {"crc": 0, "csize": 0, "usize": 0}
    d1 = b"PK\x07\x08" + p32(crc32(HELLO)) + p32(len(HELLO)) * 2
    d2 = b"PK\x07\x08" + p32(crc32(TEXT)) + p32(len(c)) + p32(len(TEXT))
    last = ZE(b"cut", TEXT, 12, bz2.compress(TEXT)).body()
    return (ZE(b"stored", HELLO, flags=8, desc=d1, lx=xl, local=zero).body() +
            ZE(b"deflated", TEXT, 8, c, flags=8, desc=d2, local=zero).body() +
            last[:len(last) - 30])


@seed("zip.oversized__ppmd8-256mb-huge-size")
def _():
    param = p16((6 - 1) | (0xFF << 4) | (0 << 12))
    pay = param + b"\x12" + noise(200, b"ppmd8")
    z = xtra(1, p64(1 << 40) + p64(len(pay)))
    return zip_build([ZE(b"ppmd", b"", 98, pay, csize=M32, usize=M32,
                         lx=z, cx=z, need=63)], zip64=True, count=1 << 20)


# ------------------------------------------------------------------ 7-Zip

def n7(v):
    for i in range(8):
        if v < 1 << (7 * (i + 1)):
            first = ((0xFF00 >> i) & 0xFF) | (v >> (8 * i))
            return bytes([first]) + (v & ((1 << (8 * i)) - 1)).to_bytes(i, "little")
    return b"\xff" + p64(v)


def n7long(v):
    return b"\xff" + p64(v)


def coder(cid, props=None, nin=1, nout=1):
    cplx = nin != 1 or nout != 1
    out = bytes([len(cid) | (0x10 if cplx else 0) |
                 (0x20 if props is not None else 0)]) + cid
    if cplx:
        out += n7(nin) + n7(nout)
    if props is not None:
        out += n7(len(props)) + props
    return out


def folder(coders, binds=(), packed=()):
    out = n7(len(coders)) + b"".join(coders)
    for a, b in binds:
        out += n7(a) + n7(b)
    return out + b"".join(n7(i) for i in packed)


C_COPY, C_LZMA, C_LZMA2 = b"\x00", b"\x03\x01\x01", b"\x21"
C_BZ2, C_DEFL, C_PPMD = b"\x04\x02\x02", b"\x04\x01\x08", b"\x03\x04\x01"
C_DELTA, C_X86, C_BCJ2 = b"\x03", b"\x03\x03\x01\x03", b"\x03\x03\x01\x1b"
C_ARM = b"\x03\x03\x05\x01"
LZP = b"\x5d" + p32(65536)


def lzraw(d, v2=False, pre=None):
    f = [pre] if pre else []
    f.append({"id": lzma.FILTER_LZMA2 if v2 else lzma.FILTER_LZMA1,
              "dict_size": 65536, "lc": 3, "lp": 0, "pb": 2})
    return lzma.compress(d, format=lzma.FORMAT_RAW, filters=f)


def bitvec(bits):
    out = bytearray((len(bits) + 7) // 8)
    for i, b in enumerate(bits):
        if b:
            out[i // 8] |= 0x80 >> (i % 8)
    return bytes(out)


class Fold:
    def __init__(self, desc, unpack, packs, contents):
        self.desc, self.unpack = desc, unpack
        self.packs, self.contents = packs, contents


def simple(cid, props, packed, contents):
    return Fold(folder([coder(cid, props)]), [sum(map(len, contents))],
                [packed], contents)


def chain(cid, props, fid, fprops, packed, data):
    return Fold(folder([coder(cid, props), coder(fid, fprops)], [(1, 0)]),
                [len(data), len(data)], [packed], [data])


def streams7(pos, folds, sub=True, digest=None, num=n7):
    packs = [p for f in folds for p in f.packs]
    o = b"\x06" + num(pos) + num(len(packs)) + b"\x09"
    o += b"".join(num(len(p)) for p in packs) + b"\x00"
    o += b"\x07\x0b" + num(len(folds)) + b"\x00"
    o += b"".join(f.desc for f in folds) + b"\x0c"
    o += b"".join(num(u) for f in folds for u in f.unpack)
    if digest is not None:
        o += b"\x0a\x01" + p32(digest)
    o += b"\x00"
    if sub:
        o += b"\x08\x0d" + b"".join(num(len(f.contents)) for f in folds)
        if any(len(f.contents) > 1 for f in folds):
            o += b"\x09" + b"".join(num(len(c)) for f in folds
                                    for c in f.contents[:-1])
        crcs = [crc32(c) for f in folds for c in f.contents]
        if crcs:
            o += b"\x0a\x01" + b"".join(map(p32, crcs))
        o += b"\x00"
    return o + b"\x00"


def prop(t, d):
    return bytes([t]) + n7(len(d)) + d


def files7(files, times=False, count=None):
    """files: list of (name, kind, attributes); kind is data, empty or dir."""
    o = b"\x05" + n7(len(files) if count is None else count)
    empt = [k != "data" for _, k, _ in files]
    if any(empt):
        o += prop(0x0E, bitvec(empt))
        o += prop(0x0F, bitvec([k == "empty" for _, k, _ in files
                                if k != "data"]))
    o += prop(0x11, b"\x00" + b"".join((n + "\0").encode("utf-16-le")
                                       for n, _, _ in files))
    if times:
        ft = p64((T0 + 11644473600) * 10 ** 7 + 1234567)
        o += prop(0x19, b"\0\0\0")
        o += prop(0x12, b"\x01\x00" + ft * len(files))
        o += prop(0x13, b"\x01\x00" + ft * len(files))
        some = [i % 2 == 0 for i in range(len(files))]
        o += prop(0x14, b"\x00" + bitvec(some) + b"\x00" + ft * sum(some))
    o += prop(0x15, b"\x01\x00" + b"".join(p32(a) for _, _, a in files))
    return o + b"\x00"


def wrap7(body, header):
    start = p64(len(body)) + p64(len(header)) + p32(crc32(header))
    return (b"7z\xbc\xaf\x27\x1c\x00\x04" + p32(crc32(start)) + start +
            body + header)


def seven(folds, files, encoded=False, times=False, num=n7, count=None):
    body = b"".join(p for f in folds for p in f.packs)
    hdr = b"\x01"
    if folds:
        hdr += b"\x04" + streams7(0, folds, num=num)
    hdr += files7(files, times, count) + b"\x00"
    if encoded:
        pk = lzraw(hdr)
        f = simple(C_LZMA, LZP, pk, [hdr])
        eh = b"\x17" + streams7(len(body), [f], sub=False, digest=crc32(hdr))
        return wrap7(body + pk, eh)
    return wrap7(body, hdr)


def uattr(mode):
    return 0x8000 | (mode << 16) | (0x10 if mode & 0o170000 == 0o040000 else 0)


REG = uattr(0o100644)


class RangeEnc:
    def __init__(self):
        self.low, self.range, self.cache, self.n = 0, M32, 0, 1
        self.out = bytearray()

    def shift(self):
        if self.low < 0xFF000000 or self.low > M32:
            carry, b = self.low >> 32, self.cache
            while self.n:
                self.out.append((b + carry) & 255)
                b = 255
                self.n -= 1
            self.cache = (self.low >> 24) & 255
        self.n += 1
        self.low = (self.low & 0xFFFFFF) << 8

    def bit(self, p, i, b):
        bound = (self.range >> 11) * p[i]
        if b:
            self.low += bound
            self.range -= bound
            p[i] -= p[i] >> 5
        else:
            self.range = bound
            p[i] += (2048 - p[i]) >> 5
        while self.range < 1 << 24:
            self.range = (self.range << 8) & M32
            self.shift()

    def finish(self):
        for _ in range(5):
            self.shift()
        return bytes(self.out)


def bcj2(data):
    main, call, jump = bytearray(), bytearray(), bytearray()
    rc, p, prev, i = RangeEnc(), [1024] * 258, 0, 0
    while i < len(data):
        b = data[i]
        main.append(b)
        i += 1
        if (b & 0xFE) == 0xE8 or (prev == 0x0F and (b & 0xF0) == 0x80):
            k = prev if b == 0xE8 else 256 if b == 0xE9 else 257
            if i + 4 <= len(data):
                rc.bit(p, k, 1)
                dest = int.from_bytes(data[i:i + 4], "little")
                dst = call if b == 0xE8 else jump
                dst += ((dest + i + 4) & M32).to_bytes(4, "big")
                i += 4
                prev = dest >> 24
            else:
                rc.bit(p, k, 0)
                prev = b
        else:
            prev = b
    return bytes(main), bytes(call), bytes(jump), rc.finish()


@seed("7zip.valid__copy-substreams-times-empty")
def _():
    parts = [HELLO, TEXT[:60], b"a.txt"]
    return seven([simple(C_COPY, None, b"".join(parts), parts)], [
        ("dir", "dir", uattr(0o040755)), ("dir/a.txt", "data", REG),
        ("dir/b\u00e9.txt", "data", REG), ("empty", "empty", REG),
        ("dir/link", "data", uattr(0o120777))], times=True)


@seed("7zip.valid__encoded-header-lzma-bcj-x86")
def _():
    d = x86_sample(20)
    return seven([
        chain(C_LZMA, LZP, C_X86, None,
              lzraw(d, pre={"id": lzma.FILTER_X86}), d),
        simple(C_LZMA2, b"\x08", lzraw(TEXT, True), [TEXT])],
        [("prog.exe", "data", 0x20), ("t.txt", "data", REG)], encoded=True)


@seed("7zip.valid__bcj2-four-streams")
def _():
    d = x86_sample(24)
    main, call, jump, rc = bcj2(d)
    desc = folder([coder(C_LZMA, LZP), coder(C_BCJ2, None, 4, 1)],
                  [(1, 0)], [0, 2, 3, 4])
    return seven([Fold(desc, [len(main), len(d)],
                       [lzraw(main), call, jump, rc], [d])],
                 [("bcj2.exe", "data", 0x20)])


@seed("7zip.valid__deflate-bzip2-delta-arm-folders")
def _():
    ramp = bytes((i * 3 + (i % 4) * 50) & 255 for i in range(256))
    arm = b"".join(p32(0xEB000010 + i) + p32(0xE1A00000) for i in range(20))
    return seven([
        simple(C_DEFL, None, deflate(TEXT), [TEXT[:100], TEXT[100:]]),
        simple(C_BZ2, None, bz2.compress(TEXT), [TEXT]),
        chain(C_LZMA2, b"\x08", C_DELTA, b"\x03",
              lzraw(ramp, True, {"id": lzma.FILTER_DELTA, "dist": 4}), ramp),
        chain(C_LZMA2, b"\x08", C_ARM, None,
              lzraw(arm, True, {"id": lzma.FILTER_ARM}), arm)],
        [(n, "data", REG) for n in ("d1", "d2", "bz", "delta", "arm")])


@seed("7zip.boundary__nine-byte-numbers-zero-substreams")
def _():
    unused = simple(C_COPY, None, b"unused", [b"unused"])
    unused.contents = []
    return seven([unused, simple(C_COPY, None, b"x", [b"x"])],
                 [("one", "data", REG)], num=n7long)


@seed("7zip.boundary__delta-256-nine-files")
def _():
    d = bytes(range(256)) + b"\x07"
    files = [("z", "data", REG)]
    files += [("e%d" % i, "empty", REG) for i in range(7)]
    files += [("y", "data", REG)]
    return seven([
        chain(C_LZMA2, b"\x08", C_DELTA, b"\xff",
              lzraw(d, True, {"id": lzma.FILTER_DELTA, "dist": 256}), d),
        simple(C_LZMA2, b"\x00", lzraw(b"1", True), [b"1"])], files)


@seed("7zip.semantic__ppmd-noise-bad-crc-odd-modes")
def _():
    f = simple(C_PPMD, b"\x06" + p32(1 << 20), b"\x00" + noise(160, b"p7"),
               [b"a" * 100, b"b" * 200])
    return seven([f], [("dir-with-data", "data", uattr(0o040755)),
                       ("link", "data", uattr(0o120777)),
                       ("../up", "empty", uattr(0o120777))])


@seed("7zip.malformed__bcj2-four-coders-bad-bindings")
def _():
    d = x86_sample(12)
    main, call, jump, rc = bcj2(d)
    desc = folder([coder(C_LZMA, LZP), coder(C_LZMA, LZP), coder(C_LZMA, LZP),
                   coder(C_BCJ2, None, 4, 1)],
                  [(5, 0), (4, 1), (3, 2)], [2, 1, 0, 0])
    return seven([Fold(desc, [len(jump), len(call), len(main), len(d)],
                       [lzraw(main), rc, lzraw(call), lzraw(jump)], [d])],
                 [("x.exe", "data", 0x20)])


@seed("7zip.truncated__end-header-cut")
def _():
    f = seven([simple(C_LZMA, LZP, lzraw(TEXT), [TEXT])],
              [("cut-name.txt", "data", REG), ("e", "empty", REG)], times=True)
    return f[:-60]


@seed("7zip.oversized__file-count-and-unpack-size")
def _():
    f = simple(C_LZMA, LZP, lzraw(HELLO), [HELLO])
    f.unpack = [1 << 40]
    return seven([f], [("huge", "data", REG)], count=1000000)


# ------------------------------------------------------ RAR bit streams

class Bits:
    def __init__(self):
        self.s = []
        self.n = 0

    def put(self, v, n):
        if n:
            self.s.append(format(v & ((1 << n) - 1), "0%db" % n))
            self.n += n

    def align(self):
        self.put(0, -self.n % 8)

    def data(self):
        s = "".join(self.s)
        s += "0" * (-len(s) % 8)
        return int(s, 2).to_bytes(len(s) // 8, "big") if s else b""


LBITS = [0 if i < 8 else i // 4 - 1 for i in range(44)]
LBASE = [i if i < 8 else (4 | (i & 3)) << (i // 4 - 1) for i in range(44)]
OBITS = [0 if i < 4 else i // 2 - 1 for i in range(60)]
OBASE = [i if i < 4 else (2 | (i & 1)) << (i // 2 - 1) for i in range(60)]
SBASE = [0, 4, 8, 16, 32, 64, 128, 192]
SBITS = [2, 2, 3, 4, 5, 6, 6, 6]
SIZES3 = (299, 60, 17, 28)
SIZES5 = (306, 64, 16, 44)


def slot(bases, v, limit):
    return max(i for i in range(limit) if bases[i] <= v)


def vmnum(b, v):
    if v < 16:
        b.put(0, 2), b.put(v, 4)
    elif v < 256:
        b.put(1, 2), b.put(v, 8)
    elif v < 65536:
        b.put(2, 2), b.put(v, 16)
    else:
        b.put(3, 2), b.put(v, 32)


class LZ:
    """Token writer for RAR 2.9 (v=3) and RAR 5 (v=5) LZ streams."""

    def __init__(self, v, hist=b""):
        self.v = v
        self.win = bytearray(hist)
        self.plain = bytearray()
        self.blocks = [[]]
        self.old = [1, 1, 1, 1]
        self.last = (1, 2)

    def tok(self, *t):
        self.blocks[-1].append(t)

    def raw(self, v, n):
        self.tok(None, v, n)

    def lit(self, data, plain=None):
        for c in data:
            self.tok(0, c)
        self.win += data
        self.plain += data if plain is None else plain
        return self

    def copy(self, off, n):
        for _ in range(n):
            c = self.win[-off]
            self.win.append(c)
            self.plain.append(c)
        self.last = (off, n)

    def match(self, off, n):
        if self.v == 3:
            base, first, lim = 3, 271, 28
            adj = (off >= 0x2000) + (off >= 0x40000)
        else:
            base, first, lim = 2, 262, 44
            adj = (off > 0x100) + (off > 0x2000) + (off > 0x40000)
        v = n - base - adj
        i = slot(LBASE, v, lim)
        self.tok(0, first + i)
        self.raw(v - LBASE[i], LBITS[i])
        j = slot(OBASE, off - 1, 60)
        rest, nb = off - 1 - OBASE[j], OBITS[j]
        self.tok(1, j)
        if nb >= 4:
            self.raw(rest >> 4, nb - 4)
            self.tok(2, rest & 15)
        else:
            self.raw(rest, nb)
        self.old = [off] + self.old[:3]
        self.copy(off, n)
        return self

    def rep(self, idx, n):
        self.tok(0, (259 if self.v == 3 else 258) + idx)
        i = slot(LBASE, n - 2, 28 if self.v == 3 else 44)
        self.tok(3, i)
        self.raw(n - 2 - LBASE[i], LBITS[i])
        off = self.old.pop(idx)
        self.old.insert(0, off)
        self.copy(off, n)
        return self

    def again(self):
        self.tok(0, 258 if self.v == 3 else 257)
        self.copy(*self.last)
        return self

    def short(self, off):  # RAR 2.9 only
        i = slot(SBASE, off - 1, 8)
        self.tok(0, 263 + i)
        self.raw(off - 1 - SBASE[i], SBITS[i])
        self.old = [off] + self.old[:3]
        self.copy(off, 2)
        return self

    def block(self):
        if self.v == 3:
            self.tok(0, 256)
            self.raw(1, 1)
        self.blocks.append([])
        return self

    def filter3(self, index, length, prog, regs=()):
        b = Bits()
        flags = 0x80 | 0x20 | (0x10 if regs else 0)
        vmnum(b, index)
        vmnum(b, 0)
        vmnum(b, length)
        if regs:
            b.put(sum(1 << r for r, _ in regs), 7)
            for _, v in regs:
                vmnum(b, v)
        if prog is not None:
            vmnum(b, len(prog))
            for c in prog:
                b.put(c, 8)
        code = b.data() + b"\0"
        n = len(code)
        self.tok(0, 257)
        if n <= 6:
            self.raw(flags | (n - 1), 8)
        elif n < 263:
            self.raw(flags | 6, 8)
            self.raw(n - 7, 8)
        else:
            self.raw(flags | 7, 8)
            self.raw(n, 16)
        for c in code:
            self.raw(c, 8)
        return self

    def filter5(self, start, length, kind, channels=1):
        self.tok(0, 256)
        for v in (start, length):
            n = max(1, (v.bit_length() + 7) // 8)
            self.raw(n - 1, 2)
            for c in v.to_bytes(n, "little"):
                self.raw(c, 8)
        self.raw(kind, 3)
        if kind == 0:
            self.raw(channels - 1, 5)
        return self

    def _tables(self, bits, toks, old):
        sizes = SIZES3 if self.v == 3 else SIZES5
        codes, lens = [], []
        for t, size in enumerate(sizes):
            used = sorted({x[1] for x in toks if x[0] == t})
            n = max(1, (len(used) - 1).bit_length()) if used else 0
            codes.append({s: (i, n) for i, s in enumerate(used)})
            lens += [n if s in codes[t] else 0 for s in range(size)]
        for _ in range(20):  # flat 5-bit pre-code: code == symbol
            bits.put(5, 4)
        i = 0
        while i < len(lens):
            run = 0
            while i + run < len(lens) and lens[i + run] == 0 and run < 138:
                run += 1
            if run >= 11:
                bits.put(19, 5), bits.put(run - 11, 7)
                i += run
            elif run >= 3:
                bits.put(18, 5), bits.put(run - 3, 3)
                i += run
            else:
                bits.put((lens[i] - old[i]) & 15, 5)
                i += 1
        return codes, lens

    @staticmethod
    def _emit(bits, toks, codes):
        for t in toks:
            if t[0] is None:
                bits.put(t[1], t[2])
            else:
                bits.put(*codes[t[0]][t[1]])

    def encode(self):
        if self.v == 3:
            self.tok(0, 256)
            self.raw(1, 2)
            bits, old = Bits(), [0] * sum(SIZES3)
            for k, toks in enumerate(self.blocks):
                bits.align()
                bits.put(0, 1)
                bits.put(1 if k else 0, 1)  # later blocks keep the old table
                codes, old = self._tables(bits, toks, old)
                self._emit(bits, toks, codes)
            return bits.data()
        out = b""
        for k, toks in enumerate(self.blocks):
            bits = Bits()
            codes, _ = self._tables(bits, toks, [0] * sum(SIZES5))
            self._emit(bits, toks, codes)
            out += block5(bits.data(), (bits.n - 1) % 8,
                          k == len(self.blocks) - 1)
        return out


def block5(body, lastbits, last, size=None):
    n = len(body) if size is None else size
    sz = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "little")
    fl = lastbits | ((len(sz) - 1) << 3) | (0x40 if last else 0) | 0x80
    ck = 0x5A ^ fl
    for c in sz:
        ck ^= c
    return bytes([fl, ck]) + sz + body


def delta_enc(data, ch):
    out = bytearray()
    for c in range(ch):
        prev = 0
        for i in range(c, len(data), ch):
            out.append((prev - data[i]) & 255)
            prev = data[i]
    return bytes(out)


def e8_enc(data, base, e9=False):
    d = bytearray(data)
    i = 0
    while i <= len(d) - 5:
        if d[i] == 0xE8 or (e9 and d[i] == 0xE9):
            v = (int.from_bytes(d[i + 1:i + 5], "little") + base + i + 1) & M32
            d[i + 1:i + 5] = p32(v)
            i += 5
        else:
            i += 1
    return bytes(d)


def arm_enc(data, base):
    d = bytearray(data)
    for i in range(0, len(d) - 3, 4):
        if d[i + 3] == 0xEB:
            v = int.from_bytes(d[i:i + 3], "little") + (base + i) // 4
            d[i:i + 3] = (v & 0xFFFFFF).to_bytes(3, "little")
    return bytes(d)


def forge(length, crc):
    """Bytes with a given CRC-32 whose XOR is 0 (a RAR VM program check).

    Readers recognise the standard filters by length and CRC only."""
    def f(b):
        x = 0
        for c in b:
            x ^= c
        return crc32(b) | (x << 32)

    f0 = f(bytearray(length))
    where = [(i, b) for i in [0, *range(length - 8, length)] for b in range(8)]
    basis = {}

    def reduce(v, m):
        while v:
            h = v.bit_length() - 1
            if h not in basis:
                return v, m
            v ^= basis[h][0]
            m ^= basis[h][1]
        return 0, m

    for k, (i, b) in enumerate(where):
        t = bytearray(length)
        t[i] = 1 << b
        v, m = reduce(f(t) ^ f0, 1 << k)
        if v:
            basis[v.bit_length() - 1] = (v, m)
    v, m = reduce(f0 ^ crc, 0)
    if v:
        raise ValueError("no solution")
    out = bytearray(length)
    for k, (i, b) in enumerate(where):
        if m >> k & 1:
            out[i] ^= 1 << b
    if f(out) != crc:
        raise ValueError("forge failed")
    return bytes(out)


# ------------------------------------------------------------------ RAR 4

SIG3 = b"Rar!\x1a\x07\x00"
DOS = 0x58221883


def r3_block(t, flags, body=b"", crc=None):
    h = bytes([t]) + p16(flags) + p16(7 + len(body)) + body
    return p16(crc32(h) if crc is None else crc) + h


def r3_main(flags=0):
    return SIG3 + r3_block(0x73, flags, bytes(6))


R3_END = r3_block(0x7B, 0x4000)


def r3_file(name, data=b"", payload=None, method=0x30, flags=0, mode=0o100644,
            host=3, tail=b"", high=None, psize=None, usize=None, crc=None,
            t=0x74, hcrc=None):
    payload = data if payload is None else payload
    ps = len(payload) if psize is None else psize
    us = len(data) if usize is None else usize
    body = (p32(ps) + p32(us) + bytes([host]) +
            p32(crc32(data) if crc is None else crc) + p32(DOS) +
            bytes([29, method]) + p16(len(name)) + p32(mode))
    if high is not None:
        flags |= 0x100
        body += p32(high[0]) + p32(high[1])
    return r3_block(t, 0x8000 | flags, body + name + tail, hcrc) + payload


def r3_lz(name, lz, **kw):
    enc = lz.encode()
    return r3_file(name, bytes(lz.plain), enc, 0x33, **kw)


def lz_sample(v):
    z = LZ(v)
    z.lit(b"abcdefghijklmnopqrstuvwxyz0123456789")
    z.match(26, 10).match(3, 20).rep(1, 5).again()
    if v == 3:
        z.short(5).short(40)
    z.lit(b"-second part-").match(60, 40).rep(2, 30)
    z.block()
    z.lit(b"New Table!").match(100, 70).match(130, 9).rep(3, 12).again()
    return z


@seed("rar.valid__stored-unicode-exttime-symlink")
def _():
    uni = b"___.txt\0" + bytes([0x04, 0x57, 0x36, 0x43, 0x3A, 0x02])
    ext = (p16(0xB8D0) + b"\x11\x22\x33" + p32(DOS) + p32(DOS + 1) + b"\x44")
    return (r3_main() +
            r3_file(b"dir", flags=0xE0, mode=0o040755) +
            r3_file(uni, HELLO, flags=0x200 | 0x1000, tail=ext) +
            r3_file(b"dir\\win.txt", HELLO, host=2, mode=0x20) +
            r3_file(b"link", b"dir/win.txt", mode=0o120777) + R3_END)


@seed("rar.valid__lzss-all-match-kinds")
def _():
    return r3_main() + r3_lz(b"lz.txt", lz_sample(3)) + R3_END


@seed("rar.valid__vm-filters-delta-e8")
def _():
    ramp = bytes((i * 5 + (i % 3) * 40) & 255 for i in range(90))
    code = x86_sample(8)
    z = LZ(3)
    z.lit(b"head")
    z.filter3(0, len(ramp), forge(0x1D, 0x0E06077D), [(0, 3)])
    z.lit(delta_enc(ramp, 3), ramp)
    pos = len(z.win)
    z.filter3(2, len(code), forge(0x35, 0xAD576887))
    z.lit(e8_enc(code, pos), code)
    pos = len(z.win)
    z.filter3(3, len(code), forge(0x39, 0x3CD7E57E))
    z.lit(e8_enc(code, pos, True), code)
    z.lit(b"tail")
    return r3_main() + r3_lz(b"filtered.bin", z) + R3_END


@seed("rar.valid__large-header-newsub-comment")
def _():
    z = LZ(3).lit(b"large header ").match(13, 100)
    return (r3_main(0x0014) +
            r3_file(b"CMT", b"a comment", t=0x7A, mode=0) +
            r3_file(b"large.bin", HELLO, high=(0, 0)) +
            r3_lz(b"sub\\large.lz", z, high=(0, 0), host=2) +
            r3_file(b"salted", HELLO, flags=0x400, tail=noise(8)) + R3_END)


@seed("rar.boundary__lzss-max-length-window-start")
def _():
    z = LZ(3).lit(b"AB")
    z.match(2, 258).match(1, 3).rep(1, 257).match(len(z.win), 258)
    z.short(1).short(256)
    z.lit(b"x" * (1023 - len(z.win)) if len(z.win) < 1023 else b"x")
    return r3_main() + r3_lz(b"max", z) + R3_END


@seed("rar.boundary__zero-one-byte-and-name-limits")
def _():
    return (r3_main() + r3_file(b"zero") + r3_file(b"one", b"1") +
            r3_file(b"z5", b"", b"", 0x35) +
            r3_file(b"n" * 255, b"2") + r3_file(b"m" * 1024, b"3") +
            r3_file(b"", b"4") + R3_END)


@seed("rar.semantic__size-crc-contradictions")
def _():
    return (r3_main() +
            r3_file(b"bad-crc", HELLO, crc=0xDEADBEEF) +
            r3_file(b"longer", HELLO, usize=500) +
            r3_file(b"shorter", TEXT, usize=4) +
            r3_file(b"dir-data", HELLO, flags=0xE0, mode=0o100644) +
            r3_lz(b"lz-size", lz_sample(3), usize=10) +
            r3_file(b"bad-hcrc", HELLO, hcrc=0x1234) + R3_END)


@seed("rar.malformed__oversubscribed-huffman")
def _():
    b = Bits()
    b.put(0, 2)
    for i in range(20):
        b.put(1 + i % 2, 4)
    return (r3_main() + r3_file(b"good", HELLO) +
            r3_file(b"huff", TEXT, b.data() + noise(120, b"h"), 0x33) + R3_END)


@seed("rar.truncated__lzss-data-cut")
def _():
    f = r3_main() + r3_file(b"ok", HELLO) + r3_lz(b"cut", lz_sample(3))
    return f[:-45]


@seed("rar.oversized__ppmd-64mb-huge-size")
def _():
    pay = bytes([0x80 | 0x40 | 0x20 | 7, 63, 2]) + b"\x21" + noise(240, b"p3")
    return (r3_main() + r3_file(b"ppmd", b"", pay, 0x35, usize=0,
                                high=(0, 256)) + R3_END)


# ------------------------------------------------------------------ RAR 5

SIG5 = b"Rar!\x1a\x07\x01\x00"


def vint(v):
    out = bytearray()
    while True:
        out.append((v & 127) | (128 if v > 127 else 0))
        v >>= 7
        if not v:
            return bytes(out)


def r5_block(t, body, extra=b"", data=None, flags=0, dsize=None, crc=None):
    h = vint(t) + vint(flags | (1 if extra else 0) |
                       (2 if data is not None else 0))
    if extra:
        h += vint(len(extra))
    if data is not None:
        h += vint(len(data) if dsize is None else dsize)
    h += body + extra
    h = vint(len(h)) + h
    return p32(crc32(h) if crc is None else crc) + h + (data or b"")


def rec5(t, d):
    inner = vint(t) + d
    return vint(len(inner)) + inner


def r5_main(flags=0, extra=b""):
    return SIG5 + r5_block(1, vint(flags), extra)


R5_END = r5_block(5, vint(0))


def r5_file(name, data=b"", payload=None, method=0, win=0, solid=False,
            mode=0o100644, host=1, extra=b"", isdir=False, usize=None,
            crc=None, t=2, dsize=None, hcrc=None, fflags=0):
    payload = data if payload is None else payload
    ff = fflags | (1 if isdir else 0) | 2 | (0 if isdir else 4)
    body = (vint(ff) + vint(len(data) if usize is None else usize) +
            vint(mode) + p32(T0))
    if not isdir:
        body += p32(crc32(data) if crc is None else crc)
    body += vint((64 if solid else 0) | (method << 7) | (win << 10))
    body += vint(host) + vint(len(name)) + name
    return r5_block(t, body, extra, None if isdir else payload, dsize=dsize,
                    crc=hcrc)


def r5_lz(name, lz, **kw):
    return r5_file(name, bytes(lz.plain), lz.encode(), 3, **kw)


def blake2sp(data):
    leaves = [hashlib.blake2s(digest_size=32, fanout=8, depth=2, leaf_size=0,
                              node_offset=i, node_depth=0, inner_size=32,
                              last_node=(i == 7)) for i in range(8)]
    for k in range(0, len(data), 64):
        leaves[(k // 64) % 8].update(data[k:k + 64])
    root = hashlib.blake2s(digest_size=32, fanout=8, depth=2, leaf_size=0,
                           node_offset=0, node_depth=1, inner_size=32,
                           last_node=True)
    for leaf in leaves:
        root.update(leaf.digest())
    return root.digest()


def redir(kind, target, flags=0):
    return rec5(5, vint(kind) + vint(flags) + vint(len(target)) + target)


@seed("rar5.valid__stored-all-extra-records")
def _():
    htime = rec5(3, vint(0x1F) + p32(T0) + p32(T0 + 1) + p32(T0 + 2) +
                 p32(111) + p32(222) + p32(333))
    win = p64((T0 + 11644473600) * 10 ** 7)
    wtime = rec5(3, vint(0x0E) + win * 3)
    owner = rec5(6, vint(15) + vint(4) + b"user" + vint(5) + b"group" +
                 vint(1000) + vint(1000))
    blake = rec5(2, vint(0) + blake2sp(TEXT))
    return (r5_main() + r5_file(b"CMT", b"comment\0", t=3, mode=0) +
            r5_file(b"dir", isdir=True, mode=0o040755) +
            r5_file(b"dir/a.txt", TEXT, extra=htime + owner + blake) +
            r5_file(b"win.txt", HELLO, host=0, mode=0x21,
                    extra=wtime + rec5(4, vint(0) + vint(3))) +
            r5_file(b"sym", mode=0o120777, extra=redir(1, b"dir/a.txt")) +
            r5_file(b"hard", extra=redir(4, b"dir/a.txt")) + R5_END)


@seed("rar5.valid__lz-two-blocks-distance-cache")
def _():
    z = lz_sample(5)
    z.match(len(z.win), 90)
    return r5_main() + r5_lz(b"lz.txt", z) + R5_END


@seed("rar5.valid__filters-delta-e8-e8e9-arm")
def _():
    ramp = bytes((i * 7 + (i % 4) * 30) & 255 for i in range(120))
    code = x86_sample(8)
    arm = b"".join(p32(0xEB000010 + i) + p32(0xE1A00000) for i in range(12))
    z = LZ(5).lit(b"head")
    z.filter5(0, len(ramp), 0, 4).lit(delta_enc(ramp, 4), ramp)
    for kind in (1, 2):
        pos = len(z.win)
        z.filter5(0, len(code), kind).lit(e8_enc(code, pos, kind == 2), code)
    z.lit(b"." * (-len(z.win) % 4))
    pos = len(z.win)
    z.filter5(0, len(arm), 3).lit(arm_enc(arm, pos), arm)
    z.lit(b"tail")
    return r5_main() + r5_lz(b"filters.bin", z) + R5_END


@seed("rar5.valid__solid-files-locator")
def _():
    a = LZ(5).lit(TEXT[:45]).match(45, 100)
    b = LZ(5, a.win).lit(b"solid ").match(120, 60).match(6, 12)
    locator = rec5(1, vint(1) + vint(0))
    return (r5_main(4, locator) + r5_lz(b"first", a, win=1) +
            r5_lz(b"second", b, win=1, solid=True) + R5_END)


@seed("rar5.boundary__name-length-2047-2048")
def _():
    return (r5_main() + r5_file(b"zero") + r5_file(b"o", b"1") +
            r5_file(b"n" * 2047, b"2") + r5_file(b"m" * 2048, b"3") + R5_END)


@seed("rar5.boundary__filter-min-length-32-channels")
def _():
    z = LZ(5).lit(b"z")
    z.filter5(0, 4, 0, 32).lit(delta_enc(b"abcd", 32), b"abcd")
    d = bytes(range(33))
    z.filter5(0, 33, 0, 32).lit(delta_enc(d, 32), d)
    z.filter5(0, 4, 1).lit(b"\xe8\x01\x02\x03")
    z.match(1, 2).match(len(z.win), 4097)
    z.filter5(0, 3, 2).lit(b"end")
    return r5_main() + r5_lz(b"minfilter", z) + R5_END


@seed("rar5.semantic__hash-size-redirect-conflicts")
def _():
    z = lz_sample(5)
    return (r5_main() +
            r5_file(b"bad-blake", HELLO, extra=rec5(2, vint(0) + bytes(32))) +
            r5_file(b"bad-crc", HELLO, crc=1) +
            r5_file(b"link-with-data", HELLO, extra=redir(1, b"x", 1)) +
            r5_file(b"self", extra=redir(4, b"self")) +
            r5_file(b"unknown-size", HELLO, usize=0, fflags=8) +
            r5_lz(b"lz-longer", z, usize=4000) + R5_END)


@seed("rar5.malformed__second-block-bad-checksum")
def _():
    z = LZ(5).lit(TEXT[:50]).match(20, 30)
    z.block().lit(b"next block").match(9, 30)
    enc = bytearray(z.encode())
    szlen = ((enc[0] >> 3) & 3) + 1
    second = 2 + szlen + int.from_bytes(enc[2:2 + szlen], "little")
    enc[second + 1] ^= 0x55
    bad = rec5(3, vint(0x1F) + p32(T0))
    return (r5_main() + r5_file(b"short-htime", HELLO, extra=bad) +
            r5_file(b"bad-block", bytes(z.plain), bytes(enc), 3) + R5_END)


@seed("rar5.truncated__second-block-cut")
def _():
    f = r5_main() + r5_file(b"ok", HELLO) + r5_lz(b"cut", lz_sample(5))
    return f[:-40]


@seed("rar5.oversized__window-64mb-petabyte-size")
def _():
    z = LZ(5).lit(b"abc").match(3, 4000).again().again()
    return (r5_main() + r5_lz(b"huge", z, win=9, usize=1 << 50,
                              dsize=1 << 45) + R5_END)


# ------------------------------------------------------------------ xar

XT = "2024-01-02T03:04:05Z"


def xar(files, heap=b"", alg="sha1", hsize=28, clen=None, ulen=None, toc=None,
        digest=None):
    dl = {"sha1": 20, "md5": 16, "none": 0}[alg]
    if toc is None:
        ck = ""
        if dl:
            ck = ('<checksum style="%s"><offset>0</offset><size>%d</size>'
                  '</checksum>' % (alg, dl))
        toc = ('<?xml version="1.0" encoding="UTF-8"?>\n<xar><toc>'
               '<creation-time>%s</creation-time>%s%s</toc></xar>'
               % (XT, ck, files))
    raw = toc.encode()
    z = zlib.compress(raw, 9)
    if digest is None:
        digest = hashlib.new(alg, z).digest() if dl else b""
    h = struct.pack(">IHHQQI", 0x78617221, hsize, 1,
                    len(z) if clen is None else clen,
                    len(raw) if ulen is None else ulen,
                    {"none": 0, "sha1": 1, "md5": 2}[alg])
    return h + bytes(hsize - 28) + z + digest + heap


class Heap:
    def __init__(self, alg="sha1"):
        self.alg = alg
        self.base = {"sha1": 20, "md5": 16, "none": 0}[alg]
        self.b = b""

    def add(self, data, enc=None, style="application/octet-stream", tag="data",
            size=None, length=None, offset=None, bad=False, attrs="", pre=""):
        enc = data if enc is None else enc
        off = self.base + len(self.b) if offset is None else offset
        self.b += enc
        ck = ""
        if self.alg != "none":
            def h(d):
                return hashlib.new(self.alg, b"bad" if bad else d).hexdigest()
            ck = ('<archived-checksum style="{0}">{1}</archived-checksum>'
                  '<extracted-checksum style="{0}">{2}</extracted-checksum>'
                  .format(self.alg, h(enc), h(data)))
        return ('<%s%s>%s<length>%d</length><offset>%d</offset><size>%d</size>'
                '<encoding style="%s"/>%s</%s>' % (
                    tag, attrs, pre, len(enc) if length is None else length,
                    off, len(data) if size is None else size, style, ck, tag))


def xf(i, name, inner="", typ="<type>file</type>", mode="0644"):
    return ('<file id="%d"><name>%s</name>%s<mode>%s</mode><uid>1000</uid>'
            '<gid>1000</gid><user>user</user><group>group</group>'
            '<atime>%s</atime><mtime>%s</mtime><ctime>%s</ctime>%s</file>'
            % (i, name, typ, mode, XT, XT, XT, inner))


GZ, BZ = "application/x-gzip", "application/x-bzip2"


@seed("xar.valid__gzip-bzip2-stored-sha1")
def _():
    h = Heap()
    return xar(xf(1, "a.gz", h.add(TEXT, zlib.compress(TEXT), GZ)) +
               xf(2, "b.bz", h.add(TEXT, bz2.compress(TEXT), BZ)) +
               xf(3, "c.raw", h.add(HELLO)), h.b)


@seed("xar.valid__lzma-xz-md5")
def _():
    h = Heap("md5")
    f = xf(1, "l", h.add(TEXT, lzma.compress(TEXT, format=lzma.FORMAT_ALONE),
                         "application/x-lzma"))
    f += xf(2, "x", h.add(TEXT, lzma.compress(TEXT), "application/x-xz"))
    return xar(f, h.b, "md5")


@seed("xar.valid__links-devices-flags-nesting")
def _():
    h = Heap()
    d = h.add(HELLO)
    inner = xf(2, "orig", d, '<type link="original">hardlink</type>')
    inner += xf(3, "hard", "", '<type link="2">hardlink</type>')
    inner += xf(4, "sym", '<link type="file">orig</link>',
                "<type>symlink</type>", "0777")
    dev = "<device><major>8</major><minor>1</minor></device>"
    f = xf(1, "dir", inner, "<type>directory</type>", "0755")
    f += xf(5, "chr", dev, "<type>character special</type>")
    f += xf(6, "blk", dev, "<type>block special</type>")
    f += xf(7, "pipe", "", "<type>fifo</type>")
    f += xf(8, "sock", "", "<type>socket</type>")
    f += xf(9, "flags", "<flags><UserNoDump/><UserImmutable/>"
            "<SystemArchived/></flags><ext2><NoAtime/><AppendOnly/></ext2>"
            "<inode>77</inode><deviceno>5</deviceno>")
    return xar(f, h.b)


@seed("xar.valid__xattr-base64-name-no-checksum")
def _():
    h = Heap("none")
    ea = h.add(b"attribute value" * 3, zlib.compress(b"attribute value" * 3),
               GZ, "ea", attrs=' id="0"',
               pre="<name>user.comment</name><fstype>hfs</fstype>")
    ea2 = h.add(b"v2", tag="ea", attrs=' id="1"', pre="<name>user.two</name>")
    f = xf(1, "PLACEHOLDER", ea + ea2 + h.add(TEXT, zlib.compress(TEXT), GZ))
    b64 = base64.b64encode("n\u00e4me.txt".encode()).decode()
    f = f.replace("<name>PLACEHOLDER</name>",
                  '<name enctype="base64">%s</name>' % b64)
    return xar(f, h.b, "none")


@seed("xar.boundary__nested-directories-64")
def _():
    h = Heap()
    f = xf(65, "leaf", h.add(b"1"))
    for i in range(64, 0, -1):
        f = ('<file id="%d"><name>d</name><type>directory</type>%s</file>'
             % (i, f))
    return xar(f, h.b)


@seed("xar.boundary__long-header-zero-one-sizes")
def _():
    h = Heap()
    f = xf(1, "zero", h.add(b""))
    f += xf(2, "zero-gz", h.add(b"", zlib.compress(b""), GZ))
    f += xf(3, "one", h.add(b"1"))
    f += xf(4, "max-ids", h.add(b"2"), mode="7777").replace(
        "<uid>1000<", "<uid>9223372036854775807<").replace(
        "<gid>1000<", "<gid>9223372036854775808<")
    return xar(f, h.b, hsize=64)


@seed("xar.semantic__checksum-size-overlap-conflicts")
def _():
    h = Heap()
    f = xf(1, "bad-sum", h.add(TEXT, zlib.compress(TEXT), GZ, bad=True))
    f += xf(2, "size-low", h.add(TEXT, zlib.compress(TEXT), GZ, size=10))
    f += xf(3, "wrong-codec", h.add(TEXT, zlib.compress(TEXT), BZ))
    f += xf(4, "overlap", h.add(HELLO, offset=0))
    f += xf(5, "orphan", "", '<type link="99">hardlink</type>')
    return xar(f, h.b, digest=bytes(20))


@seed("xar.malformed__bad-values-unclosed-tags")
def _():
    h = Heap("none")
    f = xf(1, "bad", h.add(HELLO), mode="09z8").replace(
        XT, "2024-13-99T99:99:99Z", 2)
    f += '<file id="x"><name enctype="base64">@@=A</name><type>weird</type>'
    f += "<data><length>-5</length><offset>1e3</offset><size></size>"
    f += '<encoding style="application/x-none"/></data><unknown><a></unknown>'
    return xar("", h.b, "none", toc="<xar><toc>" + f)


@seed("xar.truncated__heap-gzip-cut")
def _():
    h = Heap()
    body = noise(300, b"x") + TEXT
    f = xf(1, "ok", h.add(HELLO))
    f += xf(2, "cut", h.add(body, zlib.compress(body), GZ))
    return xar(f, h.b)[:-150]


@seed("xar.oversized__huge-lengths-and-toc-size")
def _():
    h = Heap()
    f = xf(1, "long", h.add(TEXT, zlib.compress(TEXT), GZ, size=1 << 60,
                            length=1 << 50))
    f += xf(2, "far", h.add(HELLO, offset=(1 << 63) - 10, size=1 << 62))
    return xar(f, h.b, ulen=1 << 30)


# ------------------------------------------------------------------ ISO 9660

SEC = 2048
DT = bytes([124, 1, 2, 3, 4, 5, 0])


def b16(v):
    return struct.pack("<H", v) + struct.pack(">H", v)


def b32(v):
    return struct.pack("<I", v) + struct.pack(">I", v)


def iso_rec(name, extent, size, flags=0, susp=b"", raw_extent=None,
            namelen=None):
    r = (b"\0" + (raw_extent or b32(extent)) + b32(size) + DT +
         bytes([flags, 0, 0]) + b16(1) +
         bytes([len(name) if namelen is None else namelen]) + name)
    if len(name) % 2 == 0:
        r += b"\0"
    r += susp
    if len(r) % 2 == 0:
        r += b"\0"
    return bytes([len(r) + 1]) + r


def iso_dir(me, parent, recs, dot=b"", dotdot=b"", size=SEC, psize=SEC):
    return (iso_rec(b"\0", me, size, 2, dot) +
            iso_rec(b"\1", parent, psize, 2, dotdot) + b"".join(recs))


def iso_vd(blocks, root, rsize=SEC, kind=1, esc=b"", lpath=18, mpath=19,
           psize=10):
    def s(t, n):
        if kind == 2:
            return t.encode("utf-16-be").ljust(n, b"\0")[:n]
        return t.encode().ljust(n, b" ")
    v = bytes([kind]) + b"CD001\x01\x00" + s("LINUX", 32) + s("SEED", 32)
    v += bytes(8) + b32(blocks) + esc.ljust(32, b"\0")
    v += b16(1) + b16(1) + b16(SEC) + b32(psize)
    v += p32(lpath) + p32(0) + struct.pack(">I", mpath) + p32(0)
    v += iso_rec(b"\0", root, rsize, 2)
    v += s("", 128) * 4 + s("", 37) * 3
    v += (b"2024010203040500" + b"\0") * 2 + (b"0" * 16 + b"\0") * 2
    return (v + b"\x01\x00").ljust(SEC, b"\0")


VDT = b"\xffCD001\x01"


def path_table(dirs, big=False):
    e = ">" if big else "<"
    out = b""
    for name, ext, parent in dirs:
        out += bytes([len(name), 0]) + struct.pack(e + "IH", ext, parent)
        out += name + (b"\0" if len(name) % 2 else b"")
    return out


def iso_img(sectors, total):
    img = bytearray(total * SEC)
    for n, d in sectors.items():
        if (n * SEC + len(d)) > len(img):
            raise ValueError("sector %d does not fit" % n)
        img[n * SEC:n * SEC + len(d)] = d
    return bytes(img)


def iso_std(root, extra, total=26, blocks=None, rsize=SEC, dirs=()):
    pt = [(b"\0", 20, 1)] + list(dirs)
    s = {16: iso_vd(total if blocks is None else blocks, 20, rsize,
                    psize=len(path_table(pt))),
         17: VDT, 18: path_table(pt), 19: path_table(pt, True), 20: root}
    s.update(extra)
    return iso_img(s, total)


def su(sig, d, ver=1):
    return sig + bytes([len(d) + 4, ver]) + d


SP = su(b"SP", b"\xbe\xef\0")
ER = su(b"ER", bytes([10, 10, 10, 1]) + b"RRIP_1991A" + b"ROCK RIDGE" +
        b"SEE SOURCE")


def px(mode, nlink=1, ino=1):
    return su(b"PX", b32(mode) + b32(nlink) + b32(1000) + b32(1000) + b32(ino))


def nm(name, flags=0):
    return su(b"NM", bytes([flags]) + name)


TF = su(b"TF", b"\x0e" + DT * 3)
DMODE = 0o040755


def rr_root(recs, nlink=2):
    return iso_dir(20, 20, recs, SP + px(DMODE, nlink) + TF + ER, px(DMODE))


@seed("iso9660.valid__rockridge-links-devices-ce")
def _():
    long_tail = nm(b"-continued-name.txt") + TF
    ce = su(b"CE", b32(22) + b32(0) + b32(len(long_tail)))
    sl = su(b"SL", b"\0" + b"\x08\0" + b"\0\x03usr" + b"\x04\0" +
            b"\0\x05a.txt")
    recs = [
        iso_rec(b"A.TXT;1", 24, len(TEXT), 0, px(0o100644, 2, 5) +
                nm(b"a.txt") + TF),
        iso_rec(b"B.TXT;1", 24, len(TEXT), 0, px(0o100644, 2, 5) +
                nm(b"hardlink.txt")),
        iso_rec(b"C.TXT;1", 25, len(HELLO), 0, px(0o100600, 1, 6) +
                nm(b"long", 1) + ce),
        iso_rec(b"DEV", 0, 0, 0, px(0o020644, 1, 7) + nm(b"dev") +
                su(b"PN", b32(0) + b32(0x0103))),
        iso_rec(b"LINK", 0, 0, 0, px(0o120777, 1, 8) + nm(b"link") + sl),
        iso_rec(b"SUB", 21, SEC, 2, px(DMODE, 2, 9) + nm(b"sub") + TF),
    ]
    sub = iso_dir(21, 20, [iso_rec(b"E.;1", 0, 0, 0, px(0o100644, 1, 10) +
                                   nm(b"empty"))], px(DMODE), px(DMODE))
    return iso_std(rr_root(recs, 3), {21: sub, 22: long_tail, 24: TEXT,
                                      25: HELLO}, dirs=[(b"SUB", 21, 1)])


@seed("iso9660.valid__joliet-el-torito")
def _():
    def u(s):
        return s.encode("utf-16-be")
    total = 30
    boot = b"\0CD001\x01" + b"EL TORITO SPECIFICATION".ljust(64, b"\0") + p32(27)
    cat = bytearray(b"\x01\0\0\0" + bytes(24) + b"\0\0\x55\xaa")
    total16 = sum(struct.unpack("<16H", bytes(cat))) & 0xFFFF
    cat[28:30] = p16(-total16)
    cat += b"\x88\0\0\0\0\0" + p16(1) + p32(29) + bytes(20)
    pt, jpt = [(b"\0", 24, 1)], [(b"\0", 25, 1), (u("Folder"), 26, 1)]
    root = iso_dir(24, 24, [iso_rec(b"LONGNAME.TXT;1", 28, len(TEXT))])
    jroot = iso_dir(25, 25, [
        iso_rec(u("Folder"), 26, SEC, 2),
        iso_rec(u("Long n\u00e4me \u65e5\u672c.txt;1"), 28, len(TEXT))])
    jsub = iso_dir(26, 25, [iso_rec(u("inner file.bin;1"), 29, len(HELLO))])
    return iso_img({
        16: iso_vd(total, 24, lpath=20, mpath=21, psize=len(path_table(pt))),
        17: boot,
        18: iso_vd(total, 25, kind=2, esc=b"%/E", lpath=22, mpath=23,
                   psize=len(path_table(jpt))),
        19: VDT, 20: path_table(pt), 21: path_table(pt, True),
        22: path_table(jpt), 23: path_table(jpt, True), 24: root, 25: jroot,
        26: jsub, 27: bytes(cat), 28: TEXT, 29: HELLO}, total)


def zisofs(chunks, usize, hdr_usize=None):
    ptr = 16 + 4 * (len(chunks) + 1)
    table, body = p32(ptr), b""
    for c in chunks:
        z = zlib.compress(c, 9) if c else b""
        body += z
        ptr += len(z)
        table += p32(ptr)
    return (b"\x37\xe4\x53\x96\xc9\xdb\xd6\x07" +
            p32(usize if hdr_usize is None else hdr_usize) +
            b"\x04\x0f\0\0" + table + body)


def zf(usize):
    return su(b"ZF", b"pz\x04\x0f" + b32(usize))


@seed("iso9660.valid__zisofs-with-zero-block")
def _():
    blk = (TEXT * 200)[:32768]
    usize = 32768 * 2 + 1000
    z = zisofs([blk, b"", blk[:1000]], usize)
    recs = [iso_rec(b"Z.TXT;1", 24, len(z), 0, px(0o100644) + nm(b"z.txt") +
                    zf(usize)),
            iso_rec(b"ZZ.TXT;1", 25, len(HELLO), 0, px(0o100644, 1, 2) +
                    nm(b"plain.txt"))]
    return iso_std(rr_root(recs), {24: z, 25: HELLO})


@seed("iso9660.valid__rockridge-relocated-directory")
def _():
    root = rr_root([
        iso_rec(b"A", 21, SEC, 2, px(DMODE, 3, 2) + nm(b"a")),
        iso_rec(b"RR_MOVED", 22, SEC, 2, px(DMODE, 3, 3) + nm(b"rr_moved"))], 4)
    a = iso_dir(21, 20, [iso_rec(b"DEEP", 0, 0, 0, px(0o100644, 1, 4) +
                                 nm(b"deep") + su(b"CL", b32(23)))],
                px(DMODE, 3), px(DMODE, 4))
    moved = iso_dir(22, 20, [iso_rec(b"DEEP", 23, SEC, 2, px(DMODE, 2, 4) +
                                     nm(b"deep") + su(b"RE", b""))],
                    px(DMODE, 3), px(DMODE, 4))
    deep = iso_dir(23, 22, [iso_rec(b"F.TXT;1", 24, len(HELLO), 0,
                                    px(0o100644, 1, 5) + nm(b"f.txt"))],
                   px(DMODE), px(DMODE, 3) + su(b"PL", b32(21)))
    return iso_std(root, {21: a, 22: moved, 23: deep, 24: HELLO}, dirs=[
        (b"A", 21, 1), (b"RR_MOVED", 22, 1), (b"DEEP", 23, 3)])


@seed("iso9660.boundary__multi-extent-sector-sizes")
def _():
    recs = [iso_rec(b"EXACT.;1", 23, SEC),
            iso_rec(b"MULTI.;1", 24, SEC, 0x80),
            iso_rec(b"MULTI.;1", 25, 1),
            iso_rec(b"ZERO.;1", 0, 0)]
    big = (TEXT * 10)[:SEC]
    return iso_std(iso_dir(20, 20, recs), {23: big, 24: big, 25: b"!"})


@seed("iso9660.boundary__directory-fills-sector-exactly")
def _():
    recs = [iso_rec(bytes([65 + i]) * 221, 0, 0) for i in range(7)]
    recs.append(iso_rec(b"Y" * 169, 0, 0))
    first = iso_dir(20, 20, recs, size=2 * SEC, psize=2 * SEC)
    if len(first) != SEC:
        raise ValueError("directory sector is %d bytes" % len(first))
    return iso_std(first + iso_rec(b"Z", 24, 1), {24: b"z"}, rsize=2 * SEC)


@seed("iso9660.semantic__directory-loop-endian-mismatch")
def _():
    recs = [iso_rec(b"BOTH.;1", 0, len(HELLO), 0, px(0o100644) + nm(b"both"),
                    raw_extent=struct.pack("<I", 24) + struct.pack(">I", 25)),
            iso_rec(b"LOOP", 20, SEC, 2, px(DMODE) + nm(b"loop")),
            iso_rec(b"SUB", 21, SEC, 2, px(0o100644) + nm(b"sub")),
            iso_rec(b"ZF.;1", 25, len(HELLO), 0, px(0o100644) + nm(b"zf") +
                    zf(5000))]
    sub = iso_dir(21, 20, [
        iso_rec(b"UP", 20, SEC, 2, px(DMODE) + nm(b"up")),
        iso_rec(b"CL", 0, 0, 0, px(DMODE) + nm(b"cl") + su(b"CL", b32(21)))])
    return iso_std(rr_root(recs), {21: sub, 24: HELLO, 25: HELLO})


@seed("iso9660.malformed__broken-susp-entries")
def _():
    recs = [
        iso_rec(b"A.;1", 24, 5, 0, px(0o100644) + b"NM\x03\x01" + nm(b"a")),
        iso_rec(b"B.;1", 24, 5, 0, px(0o120777) + nm(b"b") +
                su(b"SL", b"\0\0\xf0abc")),
        iso_rec(b"C.;1", 24, 5, 0, su(b"PX", b32(0o100644)) +
                su(b"TF", b"\xff" + DT) + b"NM\xf0\x01\0c"),
        iso_rec(b"D.;1", 24, 5, 0, px(0o100644) + nm(b"d") +
                su(b"CE", b32(22) + b32(2040) + b32(64))),
        iso_rec(b"E.;1", 24, 5, namelen=200)]
    return iso_std(rr_root(recs), {22: noise(SEC, b"ce"), 24: HELLO})


@seed("iso9660.truncated__file-data-cut")
def _():
    body = (TEXT * 20)[:4000]
    recs = [iso_rec(b"OK.;1", 23, len(HELLO), 0, px(0o100644) + nm(b"ok")),
            iso_rec(b"CUT.;1", 24, len(body), 0, px(0o100644, 1, 2) +
                    nm(b"cut"))]
    return iso_std(rr_root(recs), {23: HELLO, 24: body})[:24 * SEC + 1500]


@seed("iso9660.oversized__zisofs-4gb-huge-volume")
def _():
    z = zisofs([TEXT], len(TEXT), hdr_usize=0xFFFFFFF0)
    recs = [iso_rec(b"Z.;1", 24, 0x7FFFFFFF, 0, px(0o100644) + nm(b"z") +
                    zf(0xFFFFFFF0)),
            iso_rec(b"FAR.;1", 0x7FFFFFF0, M32, 0, px(0o100644, 1, 2) +
                    nm(b"far")),
            iso_rec(b"BIGDIR", 21, 0x00800000, 2, px(DMODE, 2, 3) +
                    nm(b"bigdir"))]
    sub = iso_dir(21, 20, [iso_rec(b"X.;1", 25, 4)])
    return iso_std(rr_root(recs), {21: sub, 24: z, 25: HELLO},
                   blocks=0xFFFFFFFF)


# ------------------------------------------------------------------ main

def main():
    if len(sys.argv) != 2:
        print("usage: %s OUTPUT_DIR" % sys.argv[0], file=sys.stderr)
        return 2
    written = 0
    for name, fn in SEEDS:
        try:
            data = bytes(fn())
            if len(data) >= 65536:
                raise ValueError("seed too large: %d bytes" % len(data))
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