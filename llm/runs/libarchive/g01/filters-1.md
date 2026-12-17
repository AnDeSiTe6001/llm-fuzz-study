```python
import base64
import bz2
import hashlib
import lzma
import os
import random
import struct
import sys
import zlib

SEEDS = []


def seed(fmt, part, desc):
    def deco(fn):
        SEEDS.append((f"{fmt}.{part}__{desc}", fn))
        return fn
    return deco


# ---------------------------------------------------------------- content

def noise(n, s=1):
    return random.Random(s).randbytes(n)


def text(n, s=1):
    rnd = random.Random(s)
    words = ["alpha", "bravo", "header", "filter", "block", "stream", "archive",
             "entry", "length", "window", "symbol", "table", "offset", "data"]
    out = []
    size = 0
    while size < n:
        w = rnd.choice(words) + rnd.choice([" ", " ", " ", "\n"])
        out.append(w)
        size += len(w)
    return "".join(out).encode()[:n]


def crc32(b):
    return zlib.crc32(b) & 0xFFFFFFFF


# ---------------------------------------------------------------- tar

def tar_entry(name, data=b"", typ=b"0", size=None, link=b"", gnu=False,
              mode=0o644):
    real = len(data) if size is None else size
    if real >= 8 ** 11:
        size_field = b"\x80" + real.to_bytes(11, "big")
    else:
        size_field = b"%011o\0" % real
    h = bytearray(512)
    h[0:100] = name[:100].ljust(100, b"\0")
    h[100:108] = b"%07o\0" % mode
    h[108:116] = b"%07o\0" % 1000
    h[116:124] = b"%07o\0" % 1000
    h[124:136] = size_field
    h[136:148] = b"%011o\0" % 1700000000
    h[148:156] = b" " * 8
    h[156:157] = typ
    h[157:257] = link[:100].ljust(100, b"\0")
    h[257:265] = b"ustar  \0" if gnu else b"ustar\x0000"
    h[265:297] = b"user".ljust(32, b"\0")
    h[297:329] = b"user".ljust(32, b"\0")
    h[148:156] = b"%06o\0 " % sum(h)
    return bytes(h) + data + b"\0" * (-len(data) % 512)


TAR_END = b"\0" * 1024


def pax_record(key, value):
    body = b" " + key + b"=" + value + b"\n"
    n = len(body)
    while len(str(n)) + len(body) != n:
        n = len(str(n)) + len(body)
    return str(n).encode() + body


def small_tar(s=1, n=300):
    return (tar_entry(b"dir/", typ=b"5", mode=0o755)
            + tar_entry(b"dir/a.txt", text(n, s))
            + tar_entry(b"dir/link", typ=b"2", link=b"a.txt")
            + TAR_END)


def gnu_long_tar():
    name = b"long/" + b"n" * 130 + b".txt"
    return (tar_entry(b"././@LongLink", name + b"\0", typ=b"L", gnu=True)
            + tar_entry(name, text(200, 5), gnu=True) + TAR_END)


def pax_tar():
    recs = (pax_record(b"path", "pax/\u00e9t\u00e9.txt".encode())
            + pax_record(b"mtime", b"1700000000.123456789")
            + pax_record(b"SCHILY.xattr.user.test", b"value"))
    return (tar_entry(b"PaxHeaders/x", recs, typ=b"x")
            + tar_entry(b"fallback.txt", text(150, 6)) + TAR_END)


# ---------------------------------------------------------------- cpio

def newc_entry(name, data=b"", mode=0o100644, ino=1, size=None, crc=False):
    nm = name + b"\0"
    fields = [ino, mode, 1000, 1000, 1, 1700000000,
              len(data) if size is None else size, 8, 1, 0, 0, len(nm),
              sum(data) & 0xFFFFFFFF if crc else 0]
    h = (b"070702" if crc else b"070701") + b"".join(b"%08x" % f for f in fields)
    h += nm
    h += b"\0" * (-len(h) % 4)
    return h + data + b"\0" * (-len(data) % 4)


def newc(crc=False, s=2, n=200):
    return (newc_entry(b"./usr", mode=0o40755, ino=1, crc=crc)
            + newc_entry(b"./usr/file", text(n, s), ino=2, crc=crc)
            + newc_entry(b"./usr/sym", b"file", mode=0o120777, ino=3, crc=crc)
            + newc_entry(b"TRAILER!!!", mode=0, ino=0, crc=crc))


def odc_entry(name, data=b"", mode=0o100644, ino=1, size=None):
    nm = name + b"\0"
    return (b"070707"
            + b"".join(b"%06o" % v for v in (1, ino, mode, 1000, 1000, 1, 0))
            + b"%011o" % 1700000000 + b"%06o" % len(nm)
            + b"%011o" % (len(data) if size is None else size) + nm + data)


def odc():
    return (odc_entry(b"odc.txt", text(180, 7))
            + odc_entry(b"TRAILER!!!", mode=0, ino=0))


# ---------------------------------------------------------------- gzip

def deflate(data, level=9, strategy=zlib.Z_DEFAULT_STRATEGY):
    c = zlib.compressobj(level, zlib.DEFLATED, -15, 9, strategy)
    return c.compress(data) + c.flush()


def gz(data, extra=None, name=None, comment=None, hcrc=False, ftext=False,
       mtime=1700000000, body=None, crc=None, isize=None, bad_hcrc=False):
    flags = (1 if ftext else 0) | (2 if hcrc else 0)
    flags |= (4 if extra is not None else 0) | (8 if name is not None else 0)
    flags |= 16 if comment is not None else 0
    h = b"\x1f\x8b\x08" + bytes([flags]) + struct.pack("<I", mtime) + b"\x02\x03"
    if extra is not None:
        h += struct.pack("<H", len(extra)) + extra
    if name is not None:
        h += name + b"\0"
    if comment is not None:
        h += comment + b"\0"
    if hcrc:
        v = crc32(h) & 0xFFFF
        h += struct.pack("<H", v ^ 0x5555 if bad_hcrc else v)
    return (h + (deflate(data) if body is None else body)
            + struct.pack("<II", crc32(data) if crc is None else crc,
                          len(data) if isize is None else isize))


@seed("gzip", "valid", "all-header-fields-two-members")
def _():
    t = small_tar()
    sub = b"AP" + struct.pack("<H", 4) + b"test"
    return (gz(t[:700], extra=sub, name=b"a.tar", comment=b"a comment",
               hcrc=True, ftext=True)
            + gz(t[700:], body=deflate(t[700:], strategy=zlib.Z_FIXED)))


@seed("gzip", "boundary", "empty-extra-and-name-stored-len-0-and-1")
def _():
    def stored(b, last):
        return bytes([last]) + struct.pack("<HH", len(b), len(b) ^ 0xFFFF) + b
    d = odc()
    body = stored(b"", 0) + stored(d[:1], 0) + stored(d[1:], 0) + stored(b"", 1)
    return gz(d, extra=b"", name=b"", comment=b"", mtime=0xFFFFFFFF, body=body)


@seed("gzip", "semantic", "wrong-header-crc-data-crc-and-isize")
def _():
    d = text(500, 11)
    return gz(d, name=b"raw-name.txt", hcrc=True, bad_hcrc=True,
              crc=0xDEADBEEF, isize=7)


@seed("gzip", "malformed", "second-member-reserved-block-type")
def _():
    t = pax_tar()
    return gz(t[:1200]) + gz(t[1200:], comment=b"bad", body=b"\x07" + noise(40))


@seed("gzip", "truncated", "inside-dynamic-huffman-data")
def _():
    g = gz(tar_entry(b"cut.txt", text(3000, 12)) + TAR_END, name=b"cut.tar")
    return g[:len(g) * 6 // 10]


@seed("gzip", "oversized", "stored-65535-and-tar-base256-size")
def _():
    t = tar_entry(b"huge.bin", text(400, 13), size=1 << 40)
    body = b"\x01" + struct.pack("<HH", 0xFFFF, 0) + t
    return gz(t, body=body, isize=0xFFFFFFFF)[:-8]


# ---------------------------------------------------------------- bzip2

def to_bits(b):
    return "".join(f"{x:08b}" for x in b)


def from_bits(s):
    s += "0" * (-len(s) % 8)
    return bytes(int(s[i:i + 8], 2) for i in range(0, len(s), 8))


@seed("bzip2", "valid", "two-streams-level-1-and-9-cpio")
def _():
    d = newc(crc=True)
    return bz2.compress(d[:350], 1) + bz2.compress(d[350:], 9)


@seed("bzip2", "boundary", "empty-stream-first-then-rle-run-255")
def _():
    # Runs of 4, 255, 259 and 260 bytes are limits of the first RLE stage.
    d = b"a" * 4 + b"b" * 255 + b"c" * 259 + b"d" * 260 + b"e"
    t = tar_entry(b"runs", d) + TAR_END
    return bz2.compress(b"", 9) + bz2.compress(t, 1)


@seed("bzip2", "semantic", "randomised-bit-on-normal-block")
def _():
    b = bytearray(bz2.compress(text(2500, 21), 5))
    b[14] |= 0x80
    return bytes(b)


@seed("bzip2", "malformed", "origptr-outside-block")
def _():
    b = bytearray(bz2.compress(small_tar(), 9))
    b[14] |= 0x7F
    b[15] = b[16] = 0xFF
    b[17] |= 0x80
    return bytes(b)


@seed("bzip2", "truncated", "second-stream-inside-block")
def _():
    t = gnu_long_tar()
    second = bz2.compress(t[900:], 9)
    return bz2.compress(t[:900], 9) + second[:len(second) // 2]


@seed("bzip2", "oversized", "32767-selectors")
def _():
    bits = to_bits(bz2.compress(small_tar(3, 900), 9))
    pos = 32 + 48 + 32 + 1 + 24
    groups = bits[pos:pos + 16].count("1")
    pos += 16 + 16 * groups + 3
    count = int(bits[pos:pos + 15], 2)
    end = pos + 15
    for _i in range(count):
        end = bits.index("0", end) + 1
    return from_bits(bits[:pos] + "1" * 15 + bits[pos + 15:end]
                     + "0" * (32767 - count) + bits[end:])


# ---------------------------------------------------------------- compress

class LZW:
    """LZW encoder that follows the code widths of libarchive's reader."""

    def __init__(self, maxbits=16, block=True):
        self.maxbits = maxbits
        self.maxcode = 1 << maxbits
        self.first = 257 if block else 256
        self.out = bytearray([0x1F, 0x9D, maxbits | (0x80 if block else 0)])
        self.acc = self.nb = 0
        self.code_end = 0
        self._clear()

    def _clear(self):
        self.table = {bytes([i]): i for i in range(256)}
        self.nxt = self.free = self.first
        self.bits = 9
        self.end = 511
        self.old = False
        self.start = len(self.out)

    def put(self, code):
        self.acc |= code << self.nb
        self.nb += self.bits
        while self.nb >= 8:
            self.out.append(self.acc & 255)
            self.acc >>= 8
            self.nb -= 8

    def align(self):
        if self.nb:
            self.out.append(self.acc & 255)
        self.acc = self.nb = 0

    def emit(self, code):
        self.put(code)
        if self.free < self.maxcode and self.old:
            self.free += 1
        if self.free > self.end:
            self.bits += 1
            self.start = len(self.out)
            self.end = (self.maxcode if self.bits == self.maxbits
                        else (1 << self.bits) - 1)
        self.old = True

    def write(self, data):
        w = b""
        for i in range(len(data)):
            c = data[i:i + 1]
            if w + c in self.table:
                w += c
                continue
            self.emit(self.table[w])
            if self.nxt < self.maxcode:
                self.table[w + c] = self.nxt
                self.nxt += 1
            w = c
        if w:
            self.emit(self.table[w])
        return self

    def reset(self):
        self.put(256)
        self.align()
        self.code_end = len(self.out)
        self.out += b"\0" * (-(len(self.out) - self.start) % self.bits)
        self._clear()
        return self

    def done(self):
        self.align()
        return bytes(self.out)


@seed("compress", "valid", "block-mode-width-change-and-reset")
def _():
    t = tar_entry(b"noise.bin", noise(1300, 31)) + small_tar(4)
    z = LZW(16)
    z.write(t[:1500])
    z.reset()
    z.write(t[1500:])
    return z.done()


@seed("compress", "boundary", "maxbits-10-table-full")
def _():
    return LZW(10).write(noise(1400, 32) + b"z" * 600).done()


@seed("compress", "semantic", "block-mode-data-with-flag-cleared")
def _():
    b = bytearray(LZW(14).write(text(900, 33)).done())
    b[2] &= 0x7F
    return bytes(b)


@seed("compress", "malformed", "code-beyond-dictionary-no-block-mode")
def _():
    z = LZW(12, block=False)
    z.write(odc()[:200])
    z.emit(511)
    z.emit(65)
    return z.done()


@seed("compress", "truncated", "inside-reset-padding")
def _():
    d = newc()
    for n in range(300, 400):
        z = LZW(16).write(d[:n]).reset()
        pad = len(z.out) - z.code_end
        if pad >= 4:
            return bytes(z.out[:z.code_end + pad // 2])
    raise ValueError("no padding found")


@seed("compress", "oversized", "long-prefix-chain-odc-size-8g")
def _():
    d = odc_entry(b"big", b"\0" * 40000, size=0o77777777777)
    return LZW(16).write(d).done()


# ---------------------------------------------------------------- xz

def varint(n):
    out = bytearray()
    while n >= 0x80:
        out.append(n & 0x7F | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


LZMA2_FLAG = b"\x21\x01\x08"          # LZMA2, 64 KiB dictionary
X86_FLAG = b"\x04\x00"
DELTA_FLAG = b"\x03\x01\x00"
LZMA2_SPEC = {"id": lzma.FILTER_LZMA2, "preset": 6, "dict_size": 1 << 16}


def xz_block(data, flags=(LZMA2_FLAG,), specs=(LZMA2_SPEC,), check=1,
             csize=False, usize=None):
    payload = lzma.compress(data, lzma.FORMAT_RAW, filters=list(specs))
    body = b""
    fl = len(flags) - 1
    if csize:
        fl |= 0x40
        body += varint(len(payload))
    if usize is not None:
        fl |= 0x80
        body += varint(usize)
    body = bytes([fl]) + body + b"".join(flags)
    body += b"\0" * (-(len(body) + 1) % 4)
    head = bytes([(len(body) + 1 + 4) // 4 - 1]) + body
    head += struct.pack("<I", crc32(head))
    if check == 1:
        chk = struct.pack("<I", crc32(data))
    elif check == 10:
        chk = hashlib.sha256(data).digest()
    else:
        chk = b""
    raw = head + payload + b"\0" * (-len(payload) % 4) + chk
    return raw, len(head) + len(payload) + len(chk), len(data)


def xz_stream(blocks, check=1, records=None):
    fl = bytes([0, check])
    out = b"\xfd7zXZ\0" + fl + struct.pack("<I", crc32(fl))
    out += b"".join(b[0] for b in blocks)
    if records is None:
        records = [(b[1], b[2]) for b in blocks]
    idx = b"\0" + varint(len(records))
    idx += b"".join(varint(u) + varint(n) for u, n in records)
    idx += b"\0" * (-len(idx) % 4)
    idx += struct.pack("<I", crc32(idx))
    tail = struct.pack("<I", len(idx) // 4 - 1) + fl
    return out + idx + struct.pack("<I", crc32(tail)) + tail + b"YZ"


@seed("xz", "valid", "delta-sha256-stream-padding-x86-no-check")
def _():
    t = small_tar(5)
    delta = {"id": lzma.FILTER_DELTA, "dist": 1}
    x86 = {"id": lzma.FILTER_X86}
    a = xz_block(t[:800], (DELTA_FLAG, LZMA2_FLAG), (delta, LZMA2_SPEC), 10,
                 csize=True, usize=800)
    b = xz_block(t[800:], (X86_FLAG, LZMA2_FLAG), (x86, LZMA2_SPEC), 0)
    return xz_stream([a], 10) + b"\0" * 8 + xz_stream([b], 0)


@seed("xz", "boundary", "zero-block-stream-then-one-byte-blocks")
def _():
    d = odc()
    blocks = [xz_block(d[:1], usize=1), xz_block(d[1:2]), xz_block(d[2:])]
    return xz_stream([]) + xz_stream(blocks)


@seed("xz", "semantic", "index-sizes-contradict-blocks")
def _():
    t = pax_tar()
    a, b = xz_block(t[:1024]), xz_block(t[1024:])
    return xz_stream([a, b], records=[(a[1], a[2] + 1), (b[1] + 4, b[2])])


@seed("xz", "malformed", "lzma2-not-last-in-filter-chain")
def _():
    good = xz_block(text(300, 41))
    bad = xz_block(text(300, 42), (LZMA2_FLAG, DELTA_FLAG))
    return xz_stream([good, bad])


@seed("xz", "truncated", "second-block-inside-lzma2-chunk")
def _():
    d = newc(n=900)
    a = xz_block(d[:500], csize=True, usize=500)
    b = xz_block(d[500:], csize=True, usize=len(d) - 500)
    full = xz_stream([a, b])
    return full[:12 + len(a[0]) + len(b[0]) * 2 // 3]


@seed("xz", "oversized", "block-header-uncompressed-size-2-62")
def _():
    return xz_stream([xz_block(gnu_long_tar(), csize=True, usize=1 << 62)])


# ---------------------------------------------------------------- lzma

def alone(data, lc=3, lp=0, pb=2, dict_size=1 << 16, size=None, props=None):
    f = [{"id": lzma.FILTER_LZMA1, "preset": 6, "dict_size": 1 << 16,
          "lc": lc, "lp": lp, "pb": pb}]
    raw = lzma.compress(data, lzma.FORMAT_ALONE, filters=f)
    p = raw[0] if props is None else props
    s = 0xFFFFFFFFFFFFFFFF if size is None else size
    return bytes([p]) + struct.pack("<IQ", dict_size, s) + raw[13:]


@seed("lzma", "valid", "known-size-lc0-lp2-pb0")
def _():
    d = newc(crc=True, s=51)
    return alone(d, lc=0, lp=2, pb=0, size=len(d))


@seed("lzma", "boundary", "smallest-non-power-of-two-dictionary")
def _():
    return alone(small_tar(52), dict_size=0x00300000)


@seed("lzma", "semantic", "size-field-smaller-than-data")
def _():
    t = small_tar(53)
    return alone(t, size=700)


@seed("lzma", "malformed", "lc-plus-lp-above-four")
def _():
    return alone(text(400, 54), props=(2 * 5 + 4) * 9 + 8)


@seed("lzma", "truncated", "unknown-size-inside-range-coded-data")
def _():
    b = alone(tar_entry(b"cut", text(2500, 55)) + TAR_END, lc=4, pb=0)
    return b[:len(b) // 2]


@seed("lzma", "oversized", "size-field-128-gib-dict-8-mib")
def _():
    return alone(odc(), dict_size=1 << 23, size=1 << 37)


# ---------------------------------------------------------------- lzip

def lzip(data, version=1, dict_byte=16, dsize=None, msize=None, trailer=True):
    body = b"LZIP" + bytes([version, dict_byte]) + alone(data, dict_size=4096)[13:]
    if not trailer:
        return body
    out = body + struct.pack("<IQ", crc32(data),
                             len(data) if dsize is None else dsize)
    if version == 1:
        out += struct.pack("<Q", len(out) + 8 if msize is None else msize)
    return out


@seed("lzip", "valid", "version-1-two-members")
def _():
    t = gnu_long_tar()
    return lzip(t[:1000]) + lzip(t[1000:], dict_byte=20)


@seed("lzip", "boundary", "empty-member-min-dict-then-max-fraction")
def _():
    # 12 is the smallest dictionary; 0xf0 is 64 KiB minus 7/16.
    return lzip(b"", dict_byte=12) + lzip(odc(), dict_byte=0xF0)


@seed("lzip", "semantic", "version-0-wrong-data-size")
def _():
    d = text(350, 61)
    return lzip(d, version=0, dsize=len(d) - 1)


@seed("lzip", "malformed", "missing-trailer-between-members")
def _():
    d = newc(s=62)
    return lzip(d[:300], trailer=False) + lzip(d[300:])


@seed("lzip", "truncated", "inside-second-member-trailer")
def _():
    t = pax_tar()
    return lzip(t[:1500]) + lzip(t[1500:])[:-11]


@seed("lzip", "oversized", "trailer-member-size-2-62")
def _():
    return lzip(small_tar(63), dict_byte=22, msize=1 << 62)


# ---------------------------------------------------------------- lz4

M32 = 0xFFFFFFFF


def xxh32(b, s=0):
    p1, p2, p3, p4, p5 = (2654435761, 2246822519, 3266489917, 668265263,
                          374761393)

    def rol(x, r):
        x &= M32
        return (x << r | x >> (32 - r)) & M32

    i, n = 0, len(b)
    if n >= 16:
        v = [(s + p1 + p2) & M32, (s + p2) & M32, s & M32, (s - p1) & M32]
        while i + 16 <= n:
            for k, w in enumerate(struct.unpack_from("<4I", b, i)):
                v[k] = rol(v[k] + w * p2, 13) * p1 & M32
            i += 16
        h = rol(v[0], 1) + rol(v[1], 7) + rol(v[2], 12) + rol(v[3], 18)
    else:
        h = s + p5
    h = (h + n) & M32
    while i + 4 <= n:
        h = rol(h + struct.unpack_from("<I", b, i)[0] * p3, 17) * p4 & M32
        i += 4
    while i < n:
        h = rol(h + b[i] * p5, 11) * p1 & M32
        i += 1
    h = (h ^ h >> 15) * p2 & M32
    h = (h ^ h >> 13) * p3 & M32
    return h ^ h >> 16


def lz4_seq(lit, offset=None, mlen=0):
    def ext(n):
        if n < 15:
            return b""
        n -= 15
        return b"\xff" * (n // 255) + bytes([n % 255])
    m = mlen - 4 if offset is not None else 0
    out = bytes([min(len(lit), 15) << 4 | min(m, 15)]) + ext(len(lit)) + lit
    if offset is not None:
        out += struct.pack("<H", offset) + ext(m)
    return out


def lz4_block(data, prefix=b""):
    buf = prefix + data
    i = anchor = len(prefix)
    end = len(buf)
    table = {buf[j:j + 4]: j for j in range(i)}
    out = bytearray()
    while i + 12 < end:
        key = buf[i:i + 4]
        c = table.get(key)
        table[key] = i
        if c is None or i - c > 65535:
            i += 1
            continue
        m = 4
        while i + m < end - 5 and buf[c + m] == buf[i + m]:
            m += 1
        out += lz4_seq(buf[anchor:i], i - c, m)
        i += m
        anchor = i
    return bytes(out + lz4_seq(buf[anchor:]))


def lz4_frame(parts, linked=False, bsum=False, csum=False, csize=None, bd=4,
              stored=(), raw_blocks=None, bad_sums=False):
    flg = 0x40 | (0 if linked else 0x20) | (0x10 if bsum else 0)
    flg |= (8 if csize is not None else 0) | (4 if csum else 0)
    desc = bytes([flg, bd << 4])
    if csize is not None:
        desc += struct.pack("<Q", csize)
    out = b"\x04\x22\x4d\x18" + desc + bytes([xxh32(desc) >> 8 & 255])
    flip = 0x1234 if bad_sums else 0
    done = b""
    for k, p in enumerate(parts):
        if raw_blocks and k in raw_blocks:
            blk, top = raw_blocks[k], 0
        elif k in stored:
            blk, top = p, 0x80000000
        else:
            blk, top = lz4_block(p, done if linked else b""), 0
        out += struct.pack("<I", len(blk) | top) + blk
        if bsum:
            out += struct.pack("<I", xxh32(blk) ^ flip)
        done += p
    out += b"\0" * 4
    if csum:
        out += struct.pack("<I", xxh32(done) ^ flip)
    return out


def lz4_legacy(parts):
    out = b"\x02\x21\x4c\x18"
    for p in parts:
        b = lz4_block(p)
        out += struct.pack("<I", len(b)) + b
    return out


@seed("lz4", "valid", "linked-blocks-skippable-frame-then-legacy")
def _():
    t = small_tar(71, 700)
    a = t[:1400]
    frame = lz4_frame([a[:600], a[600:1000], a[1000:]], linked=True, bsum=True,
                      csum=True, csize=len(a), stored=(1,))
    skip = struct.pack("<II", 0x184D2A53, 9) + b"user data"
    return frame + skip + lz4_legacy([t[1400:]])


@seed("lz4", "boundary", "block-of-exactly-64k-then-one-byte")
def _():
    t = tar_entry(b"zeros", b"\0" * 64000) + TAR_END
    return lz4_frame([t, b"\0"], csum=True, csize=len(t) + 1, stored=(1,))


@seed("lz4", "semantic", "wrong-block-and-content-checksums-and-size")
def _():
    d = newc(s=72)
    return lz4_frame([d[:256], d[256:]], bsum=True, csum=True, csize=3, bd=5,
                     bad_sums=True)


@seed("lz4", "malformed", "match-offset-before-window-start")
def _():
    d = text(400, 73)
    bad = lz4_seq(b"abcd", 60000, 40) + lz4_seq(b"tail-bytes")
    return lz4_frame([d, b""], linked=True, bd=6, raw_blocks={1: bad})


@seed("lz4", "truncated", "legacy-second-block")
def _():
    d = odc() + b""
    full = lz4_legacy([d[:120], d[120:]])
    return full[:-60]


@seed("lz4", "oversized", "skippable-frame-of-4-gib")
def _():
    t = pax_tar()
    return (lz4_frame([t], csize=1 << 62, bd=7)
            + struct.pack("<II", 0x184D2A5F, 0xFFFFFFF0) + b"short")


# ---------------------------------------------------------------- uu

def uu_line(chunk, announce=None):
    n = len(chunk) if announce is None else announce
    padded = chunk + b"\0" * (-len(chunk) % 3)
    out = bytearray([n + 32 if n else 96])
    for i in range(0, len(padded), 3):
        v = int.from_bytes(padded[i:i + 3], "big")
        for sh in (18, 12, 6, 0):
            c = v >> sh & 63
            out.append(c + 32 if c else 96)
    return bytes(out) + b"\n"


def uu_lines(data):
    return b"".join(uu_line(data[i:i + 45]) for i in range(0, len(data), 45))


def uu(data, name=b"file.bin", mode=b"644"):
    return b"begin " + mode + b" " + name + b"\n" + uu_lines(data) + b"`\nend\n"


def b64(data, name=b"file.bin", eol=b"\n"):
    e = base64.b64encode(data)
    lines = [e[i:i + 76] for i in range(0, len(e), 76)]
    return eol.join([b"begin-base64 755 " + name] + lines + [b"====", b""])


@seed("uu", "valid", "mail-text-then-uu-and-base64-crlf-sections")
def _():
    d = gz(small_tar(81))
    cut = len(d) // 2
    mail = b"From: user@example.com\nSubject: archive\n\nSee below.\n\n"
    return mail + uu(d[:cut], b"part one.gz") + b"\n" + b64(d[cut:], eol=b"\r\n")


@seed("uu", "boundary", "line-lengths-45-63-1")
def _():
    d = odc()
    out = b"begin 777 x\n"
    pos = 0
    for n in (45, 63, 1, 2, 3, 62):
        out += uu_line(d[pos:pos + n])
        pos += n
    return out + uu_lines(d[pos:]) + b"`\nend\n"


@seed("uu", "semantic", "line-length-larger-than-line")
def _():
    d = text(200, 82)
    return (b"begin 600 raw.txt\n" + uu_line(d[:45]) + uu_line(d[45:90])
            + uu_line(d[90:110], announce=45) + uu_lines(d[110:]) + b"`\nend\n")


@seed("uu", "malformed", "missing-end-line-before-next-begin")
def _():
    d = bz2.compress(newc(s=83))
    cut = len(d) // 2
    return (b"begin 644 a\n" + uu_lines(d[:cut]) + b"`\nnot-the-end\n"
            + uu(d[cut:], b"b"))


@seed("uu", "truncated", "base64-inside-quantum")
def _():
    b = b64(text(400, 84), b"cut.txt")
    return b[:b.index(b"\n") + 1 + 77 * 3 + 30]


@seed("uu", "oversized", "base64-gzip-cpio-size-4-gib")
def _():
    d = (newc_entry(b"small", b"ok")
         + newc_entry(b"huge", text(100, 85), size=0xFFFFFFFF))
    return b64(gz(d, name=b"huge.cpio"), b"huge.cpio.gz")


# ---------------------------------------------------------------- rpm

def rpm_lead(major=3, src=0):
    return (b"\xed\xab\xee\xdb" + bytes([major, 0]) + struct.pack(">HH", src, 1)
            + b"pkg-1.0-1".ljust(66, b"\0") + struct.pack(">HH", 1, 5)
            + b"\0" * 16)


def rpm_header(entries, nindex=None, hsize=None, magic=b"\x8e\xad\xe8\x01"):
    index = store = b""
    for tag, typ, val in entries:
        if typ == 4:
            store += b"\0" * (-len(store) % 4)
            blob, count = struct.pack(">I", val), 1
        elif typ == 6:
            blob, count = val + b"\0", 1
        else:
            blob, count = val, len(val)
        index += struct.pack(">IIII", tag, typ, len(store), count)
        store += blob
    return (magic + b"\0" * 4
            + struct.pack(">II", len(entries) if nindex is None else nindex,
                          len(store) if hsize is None else hsize)
            + index + store)


def pad8(b):
    return b + b"\0" * (-len(b) % 8)


def rpm_main(comp=b"gzip"):
    return [(1000, 6, b"pkg"), (1001, 6, b"1.0"), (1002, 6, b"1"),
            (1009, 4, 200), (1021, 6, b"linux"), (1022, 6, b"noarch"),
            (1124, 6, b"cpio"), (1125, 6, comp), (1126, 6, b"9")]


def rpm_sig(rest, size=None, md5=None):
    return pad8(rpm_header([
        (1000, 4, len(rest) if size is None else size),
        (1004, 7, hashlib.md5(rest).digest() if md5 is None else md5),
        (269, 6, hashlib.sha1(rest).hexdigest().encode())]))


@seed("rpm", "valid", "binary-v3-signature-gzip-newc")
def _():
    rest = rpm_header(rpm_main()) + gz(newc(s=91))
    return rpm_lead() + rpm_sig(rest) + rest


@seed("rpm", "boundary", "source-v4-empty-signature-header-lzma")
def _():
    return (rpm_lead(4, 1) + rpm_header([])
            + rpm_header([(1125, 6, b"lzma")]) + alone(newc(crc=True, s=92)))


@seed("rpm", "semantic", "compressor-tag-xz-but-bzip2-wrong-digest")
def _():
    rest = rpm_header(rpm_main(b"xz")) + bz2.compress(newc(s=93))
    return rpm_lead() + rpm_sig(rest, size=1, md5=b"\xff" * 16) + rest


@seed("rpm", "malformed", "main-header-bad-magic")
def _():
    rest = (rpm_header(rpm_main(), magic=b"\x8e\xad\xe9\x01")
            + lz4_frame([newc(s=94)]))
    return rpm_lead() + rpm_sig(rest) + rest


@seed("rpm", "truncated", "xz-payload-cut")
def _():
    d = newc(s=95, n=1200)
    rest = rpm_header(rpm_main(b"xz")) + xz_stream([xz_block(d)])
    full = rpm_lead() + rpm_sig(rest) + rest
    return full[:-200]


@seed("rpm", "oversized", "main-header-index-and-store-counts")
def _():
    rest = (rpm_header(rpm_main(), nindex=0x0FFFFFFF, hsize=0xFFFFFFF0)
            + lzip(newc(s=96)))
    return rpm_lead() + rpm_sig(rest) + rest


# ---------------------------------------------------------------- main

def main():
    outdir = sys.argv[1]
    failed = 0
    for name, fn in SEEDS:
        try:
            data = fn()
            if len(data) >= 65536:
                raise ValueError(f"seed too large: {len(data)} bytes")
            with open(os.path.join(outdir, name), "wb") as f:
                f.write(data)
        except Exception as e:
            failed += 1
            print(f"{name}: {type(e).__name__}: {e}", file=sys.stderr)
    print(f"{len(SEEDS) - failed} of {len(SEEDS)} seeds written")


if __name__ == "__main__":
    main()
```