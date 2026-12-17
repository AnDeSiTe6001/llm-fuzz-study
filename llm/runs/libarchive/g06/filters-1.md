```python
import base64
import bz2
import hashlib
import lzma
import os
import struct
import sys
import zlib
from collections import defaultdict

SEEDS = []


def seed(name):
    def register(func):
        SEEDS.append((name, func))
        return func
    return register


# ---------------------------------------------------------------- payloads

WORDS = ("archive filter header block stream window table length offset "
         "symbol literal match index footer padding member").split()


def noise(n, state=12345):
    out = bytearray()
    while len(out) < n:
        state = (state * 1103515245 + 12345) & 0x7FFFFFFF
        out.append((state >> 16) & 0xFF)
    return bytes(out)


def text(n, state=1):
    out = bytearray()
    for i, r in enumerate(noise(n, state)):
        out += WORDS[r % len(WORDS)].encode()
        out += b"\n" if i % 9 == 8 else b" "
        if len(out) >= n:
            break
    return bytes(out[:n])


def tar_header(name, size, typeflag=b"0", mode=0o644):
    h = bytearray(512)

    def put(off, value):
        h[off:off + len(value)] = value

    put(0, name.encode())
    put(100, b"%07o\0" % mode)
    put(108, b"%07o\0" % 1000)
    put(116, b"%07o\0" % 1000)
    put(124, b"%011o " % size)
    put(136, b"%011o " % 1700000000)
    put(148, b" " * 8)
    put(156, typeflag)
    put(257, b"ustar\x0000")
    put(265, b"user")
    put(297, b"user")
    put(329, b"%07o\0" % 0)
    put(337, b"%07o\0" % 0)
    put(148, b"%06o\0 " % sum(h))
    return bytes(h)


def tar(entries):
    out = b""
    for name, data in entries:
        if name.endswith("/"):
            out += tar_header(name, 0, b"5", 0o755)
        else:
            out += tar_header(name, len(data)) + data
            out += bytes(-len(data) % 512)
    return out + bytes(1024)


def small_tar():
    return tar([("d/", b""), ("d/a.txt", text(300)), ("b.bin", noise(90))])


HUGE = 0o77777777777  # largest size that fits in 11 octal digits


def newc(entries, crc=False):
    out = b""
    items = list(entries) + [("TRAILER!!!", b"")]
    for ino, (name, data) in enumerate(items, 1):
        last = name == "TRAILER!!!"
        raw = name.encode() + b"\0"
        fields = [0 if last else ino, 0 if last else 0o100644, 0, 0, 1,
                  0 if last else 1700000000, len(data), 8, 1, 0, 0,
                  len(raw), sum(data) & 0xFFFFFFFF if crc else 0]
        out += b"070702" if crc else b"070701"
        out += b"".join(b"%08X" % f for f in fields) + raw
        out += bytes(-len(out) % 4)
        out += data
        out += bytes(-len(out) % 4)
    return out


def odc_entry(name, data, size=None, mode=0o100644):
    raw = name.encode() + b"\0"
    size = len(data) if size is None else size
    head = b"070707" + b"%06o" * 7 % (1, 2, mode, 0, 0, 1, 0)
    return head + b"%011o%06o%011o" % (1700000000, len(raw), size) + raw + data


def odc(entries):
    out = b"".join(odc_entry(n, d) for n, d in entries)
    return out + odc_entry("TRAILER!!!", b"", mode=0)


# -------------------------------------------------------------------- gzip

def deflate(data, level=9):
    c = zlib.compressobj(level, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


def stored(data, final):
    n = len(data)
    return struct.pack("<BHH", int(final), n, n ^ 0xFFFF) + data


def gz(data, extra=None, name=None, comment=None, hcrc=False, body=None,
       crc=None, isize=None, bad_hcrc=False):
    flags = ((2 if hcrc else 0) | (4 if extra is not None else 0)
             | (8 if name is not None else 0)
             | (16 if comment is not None else 0))
    h = struct.pack("<BBBBIBB", 0x1F, 0x8B, 8, flags, 1700000000, 2, 3)
    if extra is not None:
        h += struct.pack("<H", len(extra)) + extra
    if name is not None:
        h += name + b"\0"
    if comment is not None:
        h += comment + b"\0"
    if hcrc:
        value = zlib.crc32(h) & 0xFFFF
        h += struct.pack("<H", value ^ 0x5555 if bad_hcrc else value)
    body = deflate(data) if body is None else body
    crc = zlib.crc32(data) if crc is None else crc
    isize = len(data) if isize is None else isize
    return h + body + struct.pack("<II", crc, isize)


@seed("gzip.valid__all-header-fields-two-members")
def _():
    t = small_tar()
    return (gz(t[:700], extra=b"AB\x04\x00abcd", name=b"first.tar",
               comment=b"a comment", hcrc=True)
            + gz(t[700:], name=b"second.tar"))


@seed("gzip.boundary__zero-length-fields-and-stored-blocks")
def _():
    t = odc([("one", b"x"), ("empty", b"")])
    body = stored(b"", False) + stored(t[:1], False) + stored(t[1:], True)
    return (gz(b"", extra=b"", name=b"", comment=b"")
            + gz(t, extra=b"", body=body))


@seed("gzip.semantic__wrong-crc-isize-and-header-crc")
def _():
    t = newc([("f", text(200))])
    return (gz(t[:150], name=b"x.cpio", hcrc=True, bad_hcrc=True,
               crc=0xDEADBEEF, isize=3)
            + gz(t[150:]))


@seed("gzip.malformed__reserved-deflate-block-type")
def _():
    t = small_tar()
    # final bit set, block type 3, following a good stored block
    body = stored(t[:1100], False) + b"\x07" + noise(40)
    return gz(t, name=b"bad.tar", body=body)


@seed("gzip.truncated__cut-in-dynamic-huffman-data")
def _():
    g = gz(tar([("long.txt", text(3000))]), comment=b"cut")
    return g[:len(g) * 2 // 3]


@seed("gzip.oversized__isize-max-and-extra-length-65535")
def _():
    t = tar_header("huge", HUGE) + text(300)
    second = struct.pack("<BBBBIBB", 0x1F, 0x8B, 8, 4, 0, 0, 255)
    return gz(t, isize=0xFFFFFFFF) + second + b"\xff\xffABCD"


# ------------------------------------------------------------------- bzip2

@seed("bzip2.valid__two-streams-level-1-and-9")
def _():
    t = small_tar()
    return bz2.compress(t[:800], 1) + bz2.compress(t[800:], 9)


@seed("bzip2.boundary__empty-stream-then-rle-run-limits")
def _():
    runs = b"".join(bytes([65 + i]) * n for i, n in
                    enumerate((1, 3, 4, 5, 254, 255, 256, 258, 259, 260)))
    return bz2.compress(b"") + bz2.compress(runs, 1)


@seed("bzip2.semantic__combined-crc-mismatch")
def _():
    b = bytearray(bz2.compress(small_tar()))
    b[-3] ^= 0xFF  # always inside the combined CRC, whatever the bit padding
    return bytes(b)


@seed("bzip2.malformed__second-stream-origptr-out-of-range")
def _():
    t = small_tar()
    second = bytearray(bz2.compress(t[600:], 1))
    # byte 14 starts with the "randomised" bit, then 24 bits of origPtr
    second[14:17] = b"\x7f\xff\xff"
    return bz2.compress(t[:600]) + bytes(second)


@seed("bzip2.truncated__cut-in-huffman-data")
def _():
    b = bz2.compress(newc([("words", text(2500))]))
    return b[:len(b) * 3 // 4]


@seed("bzip2.oversized__long-zero-run-in-huge-tar-entry")
def _():
    return bz2.compress(tar_header("huge", HUGE) + bytes(1 << 20), 9)


# ---------------------------------------------------------------- compress

class Lzw:
    """Writer for .Z data that follows the code width of the decoder."""

    def __init__(self, maxbits):
        self.maxbits = maxbits
        self.maxcode = 1 << maxbits
        self.out = bytearray([0x1F, 0x9D, 0x80 | maxbits])
        self.acc = self.nacc = 0
        self.start()

    def start(self):
        self.bits = 9
        self.end = 511
        self.free = 257
        self.first = True
        self.section = 0

    def put(self, code):
        self.acc |= code << self.nacc
        self.nacc += self.bits
        while self.nacc >= 8:
            self.out.append(self.acc & 0xFF)
            self.section += 1
            self.acc >>= 8
            self.nacc -= 8

    def flush(self):
        if self.nacc:
            self.out.append(self.acc & 0xFF)
            self.section += 1
        self.acc = self.nacc = 0

    def emit(self, code):
        self.put(code)
        if self.first:
            self.first = False
        elif self.free < self.maxcode:
            self.free += 1
        if self.free > self.end:
            self.flush()
            self.bits += 1
            self.section = 0
            self.end = (self.maxcode if self.bits == self.maxbits
                        else (1 << self.bits) - 1)

    def reset(self):
        self.put(256)
        self.flush()
        while self.section % self.bits:
            self.out.append(0)
            self.section += 1
        self.start()

    def encode(self, data):
        table = {bytes([i]): i for i in range(256)}
        nxt = 257
        w = b""
        for c in data:
            wc = w + bytes([c])
            if wc in table:
                w = wc
                continue
            self.emit(table[w])
            if nxt < self.maxcode:
                table[wc] = nxt
                nxt += 1
            w = bytes([c])
        if w:
            self.emit(table[w])

    def finish(self):
        self.flush()
        return bytes(self.out)


def lzw(data, maxbits=16):
    z = Lzw(maxbits)
    z.encode(data)
    return z.finish()


@seed("compress.valid__16-bit-with-code-width-growth")
def _():
    return lzw(tar([("words", text(2500)), ("noise", noise(700))]))


@seed("compress.boundary__10-bit-table-full-then-reset")
def _():
    t = tar([("noise", noise(1500)), ("after-reset", text(400))])
    z = Lzw(10)
    z.encode(t[:2048])
    z.reset()
    z.encode(t[2048:])
    return z.finish()


@seed("compress.semantic__block-mode-bit-cleared")
def _():
    b = bytearray(lzw(newc([("f", text(250))])))
    b[2] &= 0x7F
    return bytes(b)


@seed("compress.malformed__code-beyond-table")
def _():
    z = Lzw(12)
    z.encode(tar_header("bad", 400) + b"some file data")
    z.emit((1 << z.bits) - 1)
    z.encode(b"more")
    return z.finish()


@seed("compress.truncated__cut-inside-code")
def _():
    b = lzw(odc([("words", text(1500))]), 14)
    return b[:len(b) // 2 | 1]


@seed("compress.oversized__long-self-referencing-strings")
def _():
    return lzw(tar_header("huge", HUGE) + bytes(200000))


# ---------------------------------------------------------------------- xz

def vli(n):
    out = bytearray()
    while n >= 0x80:
        out.append(n & 0x7F | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def le32(n):
    return struct.pack("<I", n & 0xFFFFFFFF)


def pad4(b):
    return b + bytes(-len(b) % 4)


def xz_block(data, check=1, sizes=False, usize=None, filter_id=0x21,
             dict_byte=8):
    """Return (block bytes, unpadded size, uncompressed size)."""
    comp = lzma.compress(data, format=lzma.FORMAT_RAW, filters=[
        {"id": lzma.FILTER_LZMA2, "preset": 6, "dict_size": 1 << 16}])
    head = bytes([0xC0 if sizes else 0])
    if sizes:
        head += vli(len(comp)) + vli(len(data) if usize is None else usize)
    head += vli(filter_id) + b"\x01" + bytes([dict_byte])
    total = (1 + len(head) + 3) // 4 * 4
    head = bytes([total // 4]) + head
    head += bytes(total - len(head))
    head += le32(zlib.crc32(head))
    digest = (le32(zlib.crc32(data)) if check == 1
              else hashlib.sha256(data).digest())
    return (head + pad4(comp) + digest,
            len(head) + len(comp) + len(digest), len(data))


def xz_stream(blocks, check=1, records=None):
    flags = bytes([0, check])
    if records is None:
        records = [(b[1], b[2]) for b in blocks]
    index = b"\0" + vli(len(records))
    for unpadded, size in records:
        index += vli(unpadded) + vli(size)
    index = pad4(index)
    index += le32(zlib.crc32(index))
    tail = le32(len(index) // 4 - 1) + flags
    return (b"\xfd7zXZ\0" + flags + le32(zlib.crc32(flags))
            + b"".join(b[0] for b in blocks) + index
            + le32(zlib.crc32(tail)) + tail + b"YZ")


@seed("xz.valid__bcj-delta-sha256-then-padded-second-stream")
def _():
    t = small_tar()
    first = lzma.compress(
        t[:900], format=lzma.FORMAT_XZ, check=lzma.CHECK_SHA256, filters=[
            {"id": lzma.FILTER_X86},
            {"id": lzma.FILTER_DELTA, "dist": 4},
            {"id": lzma.FILTER_LZMA2, "preset": 6, "dict_size": 1 << 16}])
    second = xz_stream([xz_block(t[900:1500], sizes=True),
                        xz_block(t[1500:])])
    return first + bytes(4) + second


@seed("xz.boundary__no-blocks-then-min-dict-lp4-pb4")
def _():
    return xz_stream([]) + lzma.compress(
        small_tar(), format=lzma.FORMAT_XZ, check=lzma.CHECK_NONE, filters=[
            {"id": lzma.FILTER_LZMA2, "dict_size": 4096,
             "lc": 0, "lp": 4, "pb": 4}])


@seed("xz.semantic__index-sizes-contradict-blocks")
def _():
    t = newc([("f", text(400))])
    blocks = [xz_block(t[:200], 10), xz_block(t[200:], 10)]
    records = [(blocks[0][1], blocks[0][2] + 1),
               (blocks[1][1] + 4, blocks[1][2])]
    return xz_stream(blocks, 10, records)


@seed("xz.malformed__unknown-filter-id-in-second-block")
def _():
    t = small_tar()
    return xz_stream([xz_block(t[:1200]),
                      xz_block(t[1200:], filter_id=0x3F)])


@seed("xz.truncated__cut-in-index")
def _():
    t = odc([("f", text(500))])
    x = xz_stream([xz_block(t[i:i + 100]) for i in range(0, len(t), 100)])
    return x[:-22]


@seed("xz.oversized__block-announces-huge-uncompressed-size")
def _():
    block = xz_block(small_tar(), sizes=True, usize=(1 << 62) - 1,
                     dict_byte=24)
    return xz_stream([block], records=[(block[1], (1 << 62) - 1)])


# -------------------------------------------------------------------- lzma

class RangeEncoder:
    def __init__(self):
        self.low = 0
        self.range = 0xFFFFFFFF
        self.cache = 0
        self.pending = 1
        self.out = bytearray()
        self.probs = defaultdict(lambda: 1024)

    def shift_low(self):
        if self.low < 0xFF000000 or self.low > 0xFFFFFFFF:
            carry = self.low >> 32
            value = self.cache
            while self.pending:
                self.out.append((value + carry) & 0xFF)
                value = 0xFF
                self.pending -= 1
            self.cache = (self.low >> 24) & 0xFF
        self.pending += 1
        self.low = (self.low & 0x00FFFFFF) << 8

    def normalize(self):
        while self.range < 1 << 24:
            self.range = (self.range << 8) & 0xFFFFFFFF
            self.shift_low()

    def bit(self, key, bit):
        p = self.probs[key]
        bound = (self.range >> 11) * p
        if bit:
            self.low += bound
            self.range -= bound
            self.probs[key] = p - (p >> 5)
        else:
            self.range = bound
            self.probs[key] = p + ((2048 - p) >> 5)
        self.normalize()

    def direct(self, value, count):
        for i in reversed(range(count)):
            self.range >>= 1
            if value >> i & 1:
                self.low += self.range
            self.normalize()

    def tree(self, key, value, count):
        node = 1
        for i in reversed(range(count)):
            b = value >> i & 1
            self.bit((key, node), b)
            node = node << 1 | b

    def reverse_tree(self, key, value, count):
        node = 1
        for i in range(count):
            b = value >> i & 1
            self.bit((key, node), b)
            node = node << 1 | b


def lzma_literals(data, lc=3, lp=0, pb=2, last_distance=None):
    """LZMA1 data made of literals; optionally ends with a 2-byte match.

    last_distance is the zero-based distance and must be at least 128.
    """
    rc = RangeEncoder()
    prev = 0
    for pos, c in enumerate(data):
        rc.bit(("match", pos & ((1 << pb) - 1)), 0)
        ctx = ((pos & ((1 << lp) - 1)) << lc) + (prev >> (8 - lc))
        rc.tree(("lit", ctx), c, 8)
        prev = c
    if last_distance is not None:
        ps = len(data) & ((1 << pb) - 1)
        rc.bit(("match", ps), 1)
        rc.bit("rep", 0)
        rc.bit("len-choice", 0)
        rc.tree(("len-low", ps), 0, 3)
        n = last_distance.bit_length() - 1
        slot = 2 * n + (last_distance >> (n - 1) & 1)
        rc.tree("slot", slot, 6)
        rest = last_distance & ((1 << (n - 1)) - 1)
        rc.direct(rest >> 4, n - 5)
        rc.reverse_tree("align", rest & 15, 4)
    for _i in range(5):
        rc.shift_low()
    return bytes(rc.out)


UNKNOWN = (1 << 64) - 1


def lzma_header(dict_size, size, lc=3, lp=0, pb=2):
    return struct.pack("<BIQ", (pb * 5 + lp) * 9 + lc, dict_size, size)


def lzma_alone(data, dict_size=1 << 16, lc=3, lp=0, pb=2):
    return lzma.compress(data, format=lzma.FORMAT_ALONE, filters=[
        {"id": lzma.FILTER_LZMA1, "dict_size": dict_size,
         "lc": lc, "lp": lp, "pb": pb}])


@seed("lzma.valid__known-size-without-end-marker")
def _():
    t = small_tar()
    return lzma_header(1 << 20, len(t)) + lzma_literals(t)


@seed("lzma.boundary__min-dict-lp4-pb4-unknown-size")
def _():
    return lzma_alone(tar([("f", text(5000))]), 4096, 0, 4, 4)


@seed("lzma.semantic__declared-size-shorter-than-data")
def _():
    t = newc([("f", text(400))])
    return lzma_header(1 << 16, len(t) - 150) + lzma_literals(t)


@seed("lzma.malformed__match-distance-before-start")
def _():
    t = small_tar()[:1100]
    return (lzma_header(1 << 23, UNKNOWN)
            + lzma_literals(t, last_distance=0x123456))


@seed("lzma.truncated__cut-in-range-coded-data")
def _():
    b = lzma_alone(odc([("words", text(3000))]), 1 << 23)
    return b[:len(b) // 2]


@seed("lzma.oversized__declares-128-gib")
def _():
    t = tar_header("huge", HUGE) + text(300)
    return lzma_header(1 << 24, 1 << 37) + lzma_literals(t)


# -------------------------------------------------------------------- lzip

def lz(data, version=1, dict_code=16, body=None, size=None, member=None):
    if body is None:
        body = lzma.compress(data, format=lzma.FORMAT_RAW, filters=[
            {"id": lzma.FILTER_LZMA1, "dict_size": 4096,
             "lc": 3, "lp": 0, "pb": 2}])
    out = b"LZIP" + bytes([version, dict_code]) + body
    out += struct.pack("<IQ", zlib.crc32(data),
                       len(data) if size is None else size)
    if version:
        out += struct.pack("<Q", len(out) + 8 if member is None else member)
    return out


@seed("lzip.valid__version-0-then-version-1-member")
def _():
    t = small_tar()
    return lz(t[:1000], version=0) + lz(t[1000:], version=1)


@seed("lzip.boundary__empty-member-and-smallest-dictionary")
def _():
    t = odc([("a", b"1"), ("b", text(100))])
    return lz(b"", dict_code=12) + lz(t, dict_code=12 | 7 << 5)


@seed("lzip.semantic__wrong-member-size")
def _():
    t = small_tar()
    good = lz(t[:1300])
    return lz(t[:1300], member=len(good) + 1) + lz(t[1300:])


@seed("lzip.malformed__no-end-marker-before-trailer")
def _():
    t = newc([("f", text(200))], crc=True)
    return lz(t, body=lzma_literals(t))


@seed("lzip.truncated__cut-in-trailer")
def _():
    return lz(tar([("f", text(700))]))[:-11]


@seed("lzip.oversized__trailer-sizes-max")
def _():
    t = tar_header("huge", HUGE) + text(200)
    return lz(t, dict_code=24, size=(1 << 63) - 1, member=(1 << 63) - 1)


# --------------------------------------------------------------------- lz4

def xxh32(data, seed_value=0):
    p1, p2, p3, p4, p5 = (2654435761, 2246822519, 3266489917,
                          668265263, 374761393)
    mask = 0xFFFFFFFF

    def rotl(x, r):
        x &= mask
        return (x << r | x >> (32 - r)) & mask

    n = len(data)
    i = 0
    if n >= 16:
        v = [(seed_value + p1 + p2) & mask, (seed_value + p2) & mask,
             seed_value, (seed_value - p1) & mask]
        while i + 16 <= n:
            for k, lane in enumerate(struct.unpack_from("<4I", data, i)):
                v[k] = rotl(v[k] + lane * p2, 13) * p1 & mask
            i += 16
        h = rotl(v[0], 1) + rotl(v[1], 7) + rotl(v[2], 12) + rotl(v[3], 18)
    else:
        h = seed_value + p5
    h = (h + n) & mask
    while i + 4 <= n:
        lane = struct.unpack_from("<I", data, i)[0]
        h = rotl(h + lane * p3, 17) * p4 & mask
        i += 4
    while i < n:
        h = rotl(h + data[i] * p5, 11) * p1 & mask
        i += 1
    h = (h ^ h >> 15) * p2 & mask
    h = (h ^ h >> 13) * p3 & mask
    return h ^ h >> 16


def lz4_seq(literals, offset=None, match_len=4):
    def extend(n):
        out = b""
        if n >= 15:
            n -= 15
            out = b"\xff" * (n // 255) + bytes([n % 255])
        return out

    nlit = len(literals)
    m = 0 if offset is None else match_len - 4
    out = bytes([min(nlit, 15) << 4 | min(m, 15)]) + extend(nlit) + literals
    if offset is not None:
        out += struct.pack("<H", offset) + extend(m)
    return out


def lz4_block(data):
    out = bytearray()
    seen = {}
    anchor = i = 0
    n = len(data)
    while i <= n - 12:
        key = data[i:i + 4]
        ref = seen.get(key)
        seen[key] = i
        if ref is None or i - ref > 65535:
            i += 1
            continue
        length = 4
        while i + length < n - 5 and data[ref + length] == data[i + length]:
            length += 1
        out += lz4_seq(data[anchor:i], i - ref, length)
        i += length
        anchor = i
    out += lz4_seq(data[anchor:])
    return bytes(out)


def lz4_head(independent=True, block_sum=False, size=None, content_sum=False,
             bd=4):
    flg = (0x40 | (0x20 if independent else 0) | (0x10 if block_sum else 0)
           | (8 if size is not None else 0) | (4 if content_sum else 0))
    desc = bytes([flg, bd << 4])
    if size is not None:
        desc += struct.pack("<Q", size)
    return le32(0x184D2204) + desc + bytes([xxh32(desc) >> 8 & 0xFF])


def lz4_put(payload, raw=False, block_sum=False):
    out = le32(len(payload) | (0x80000000 if raw else 0)) + payload
    return out + (le32(xxh32(payload)) if block_sum else b"")


def lz4_legacy(chunks):
    out = le32(0x184C2102)
    for chunk in chunks:
        b = lz4_block(chunk)
        out += le32(len(b)) + b
    return out


@seed("lz4.valid__all-checksums-skippable-frame-then-legacy")
def _():
    t = small_tar()
    a = t[:1400]
    frame = (lz4_head(block_sum=True, size=len(a), content_sum=True)
             + lz4_put(lz4_block(a[:900]), block_sum=True)
             + lz4_put(a[900:], raw=True, block_sum=True)
             + le32(0) + le32(xxh32(a)))
    skip = le32(0x184D2A53) + le32(9) + b"skip this"
    return frame + skip + lz4_legacy([t[1400:]])


@seed("lz4.boundary__linked-full-64k-block-with-max-offset")
def _():
    # The second block starts with a match 65535 bytes back, which only
    # works if the decoder keeps the previous block as its dictionary.
    match_len = 40
    size = 65536 - 512 + match_len + 100
    first = tar_header("big", size) + (text(1000) * 66)[:65536 - 512]
    tail = text(100, 7)
    tail += bytes(-size % 512) + bytes(1024)
    whole = first + first[1:1 + match_len] + tail
    return (lz4_head(independent=False, content_sum=True)
            + lz4_put(lz4_block(first))
            + lz4_put(lz4_seq(b"", 65535, match_len) + lz4_seq(tail))
            + le32(0) + le32(xxh32(whole)))


@seed("lz4.semantic__content-size-and-checksum-mismatch")
def _():
    t = newc([("f", text(500))])
    return (lz4_head(size=len(t) - 77, content_sum=True, bd=5)
            + lz4_put(lz4_block(t)) + le32(0) + le32(xxh32(t) ^ 1))


@seed("lz4.malformed__zero-match-offset-in-second-block")
def _():
    t = small_tar()
    bad = lz4_seq(t[1100:1120], 0, 30) + lz4_seq(b"last literals")
    return (lz4_head(bd=6) + lz4_put(lz4_block(t[:1100]))
            + lz4_put(bad) + le32(0))


@seed("lz4.truncated__legacy-cut-in-second-block")
def _():
    t = tar([("f", text(1800))])
    return lz4_legacy([t[:1000], t[1000:]])[:-60]


@seed("lz4.oversized__second-block-announces-4-mib")
def _():
    t = tar_header("huge", HUGE) + text(300)
    return (lz4_head(size=(1 << 63) - 1, bd=7) + lz4_put(lz4_block(t))
            + le32(0x80000000 | 4 << 20) + text(100))


# ---------------------------------------------------------------------- uu

def uu_line(chunk, length=None):
    def enc(v):
        return 0x60 if v == 0 else v + 0x20

    out = bytearray([enc(len(chunk) if length is None else length)])
    chunk = chunk + bytes(-len(chunk) % 3)
    for i in range(0, len(chunk), 3):
        v = int.from_bytes(chunk[i:i + 3], "big")
        out += bytes(enc(v >> s & 63) for s in (18, 12, 6, 0))
    return bytes(out) + b"\n"


def uu_lines(data):
    return [uu_line(data[i:i + 45]) for i in range(0, len(data), 45)]


def uu(lines, name=b"data.bin", mode=b"644"):
    return (b"begin " + mode + b" " + name + b"\n" + b"".join(lines)
            + b"`\nend\n")


def b64(data, name=b"data.bin", mode=b"644"):
    return (b"begin-base64 " + mode + b" " + name + b"\n"
            + base64.encodebytes(data) + b"====\n")


@seed("uu.valid__mail-text-then-uu-and-base64-sections")
def _():
    t = odc([("a", text(300)), ("b", noise(100))])
    return (b"From: user@example.com\nSubject: two parts\n\n"
            + uu(uu_lines(t[:270]), b"part one.cpio")
            + b"\n" + b64(t[270:], b"part2.cpio"))


@seed("uu.boundary__line-lengths-45-1-2-and-63")
def _():
    t = newc([("f", text(400))])
    lines = []
    pos = 0
    for n in [45, 1, 2, 44] + [63] * (len(t) // 63 + 1):
        if pos < len(t):
            lines.append(uu_line(t[pos:pos + n]))
            pos += n
    return uu(lines, b"x", b"000")


@seed("uu.semantic__line-length-larger-than-line")
def _():
    t = small_tar()
    lines = uu_lines(t)
    lines[14] = uu_line(t[14 * 45:14 * 45 + 30], length=45)
    return uu(lines, b"short-line.tar", b"777")


@seed("uu.malformed__illegal-characters-after-good-lines")
def _():
    lines = uu_lines(gz(small_tar()))
    line = bytearray(lines[3])
    line[5:9] = b"{|}~"
    lines[3] = bytes(line)
    return uu(lines, b"bad.tar.gz")


@seed("uu.truncated__base64-cut-inside-quantum")
def _():
    b = b64(bz2.compress(tar([("f", text(900))])), b"cut.tar.bz2")
    cut = len(b) * 2 // 3
    while b[cut - 1:cut] == b"\n" or b[cut:cut + 1] == b"\n":
        cut -= 1
    return b[:cut]


@seed("uu.oversized__base64-gzip-cpio-entry-of-8-gib")
def _():
    return b64(gz(odc_entry("huge", text(300), size=HUGE)), b"huge.cpio.gz")


# --------------------------------------------------------------------- rpm

def rpm_lead(major=3, kind=0, name=b"seed-1.0-1"):
    return (b"\xed\xab\xee\xdb" + bytes([major, 0])
            + struct.pack(">HH", kind, 1) + name.ljust(66, b"\0")
            + struct.pack(">HH", 1, 5) + bytes(16))


def rpm_header(tags, nindex=None, hsize=None, magic=b"\x8e\xad\xe8\x01"):
    index = store = b""
    for tag, kind, count, data in tags:
        if kind == 4:
            store += bytes(-len(store) % 4)
        index += struct.pack(">IIII", tag, kind, len(store), count)
        store += data
    return (magic + bytes(4)
            + struct.pack(">II", len(tags) if nindex is None else nindex,
                          len(store) if hsize is None else hsize)
            + index + store)


def pad8(b):
    return b + bytes(-len(b) % 8)


def rpm_tags(compressor):
    return [(1000, 6, 1, b"seed\0"), (1001, 6, 1, b"1.0\0"),
            (1002, 6, 1, b"1\0"), (1004, 9, 1, b"A test package\0"),
            (1009, 4, 1, struct.pack(">I", 300)), (1022, 6, 1, b"noarch\0"),
            (1124, 6, 1, b"cpio\0"), (1125, 6, 1, compressor + b"\0"),
            (1126, 6, 1, b"9\0")]


def rpm_signature(rest, **kw):
    return pad8(rpm_header([
        (1000, 4, 1, struct.pack(">I", len(rest))),
        (1004, 7, 16, hashlib.md5(rest).digest())], **kw))


def rpm_cpio(crc=False):
    return newc([("./usr/share/seed/readme", text(300)),
                 ("./usr/share/seed/data", noise(60))], crc)


@seed("rpm.valid__signature-and-header-with-gzip-cpio")
def _():
    rest = rpm_header(rpm_tags(b"gzip")) + gz(rpm_cpio())
    return rpm_lead() + rpm_signature(rest) + rest


@seed("rpm.boundary__empty-signature-source-package-plain-cpio")
def _():
    return (rpm_lead(major=4, kind=1) + rpm_header([])
            + rpm_header([(1000, 6, 1, b"s\0")])
            + odc([("seed.spec", text(120))]))


@seed("rpm.semantic__wrong-md5-and-index-count")
def _():
    tags = rpm_tags(b"bzip2")
    plain = rpm_header(tags)
    store = len(plain) - 16 - 16 * len(tags)
    # One index entry too few and 16 store bytes too many: same total size.
    main = rpm_header(tags, nindex=len(tags) - 1, hsize=store + 16)
    return (rpm_lead() + rpm_signature(b"other contents")
            + main + bz2.compress(rpm_cpio(crc=True)))


@seed("rpm.malformed__signature-header-magic-broken")
def _():
    rest = rpm_header(rpm_tags(b"lzma")) + lzma_alone(rpm_cpio())
    return (rpm_lead() + rpm_signature(rest, magic=b"\x8e\xad\xe9\x01")
            + rest)


@seed("rpm.truncated__cut-in-main-header-store")
def _():
    main = rpm_header(rpm_tags(b"xz"))
    rest = main + xz_stream([xz_block(rpm_cpio())])
    return rpm_lead() + rpm_signature(rest) + main[:-25]


@seed("rpm.oversized__main-header-counts-max")
def _():
    rest = (rpm_header(rpm_tags(b"xz"), nindex=0xFFFFFFFF, hsize=0xFFFFFFFF)
            + xz_stream([xz_block(rpm_cpio())]))
    return rpm_lead() + rpm_signature(rest) + rest


# -------------------------------------------------------------------- main

def main():
    if len(sys.argv) != 2:
        print("usage: gen.py OUTPUT_DIRECTORY", file=sys.stderr)
        return 2
    written = 0
    for name, func in SEEDS:
        try:
            data = func()
            if len(data) >= 65536:
                raise ValueError("seed is too large: %d bytes" % len(data))
            with open(os.path.join(sys.argv[1], name), "wb") as f:
                f.write(data)
            written += 1
        except Exception as exc:
            print("%s: %s: %s" % (name, type(exc).__name__, exc),
                  file=sys.stderr)
    print("wrote %d of %d seeds" % (written, len(SEEDS)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
```