```python
#!/usr/bin/env python3
"""Generate deterministic seed files for fuzzing libarchive's read filters."""

import base64
import binascii
import bz2
import hashlib
import lzma
import os
import struct
import sys
import zlib

SEEDS = []


def seed(name):
    def register(func):
        SEEDS.append((name, func))
        return func
    return register


# --------------------------------------------------------------------------
# Payloads
# --------------------------------------------------------------------------

VOCAB = ("archive", "filter", "entry", "header", "block", "stream", "window",
         "code", "length", "offset", "table", "symbol", "match", "literal",
         "check", "index")


def words(n):
    """Deterministic, moderately compressible text of exactly n bytes."""
    state = 12345
    parts = []
    total = 0
    while total < n:
        state = (state * 1103515245 + 12345) & 0x7FFFFFFF
        word = VOCAB[(state >> 16) & 15]
        word += "\n" if (state >> 22) & 7 == 0 else " "
        parts.append(word)
        total += len(word)
    return "".join(parts).encode()[:n]


def tar_entry(name, data=b"", size=None, typeflag=b"0", mode=0o644, link=b""):
    if size is None:
        size = len(data)
    h = bytearray(512)

    def put(offset, value):
        h[offset:offset + len(value)] = value

    put(0, name)
    put(100, b"%07o\0" % mode)
    put(108, b"%07o\0" % 1000)
    put(116, b"%07o\0" % 1000)
    put(124, b"%011o\0" % size)
    put(136, b"%011o\0" % 1700000000)
    put(148, b" " * 8)
    put(156, typeflag)
    put(157, link)
    put(257, b"ustar\x0000")
    put(265, b"user")
    put(297, b"user")
    put(329, b"%07o\0" % 0)
    put(337, b"%07o\0" % 0)
    put(148, b"%06o\0 " % sum(h))
    return bytes(h) + data + b"\0" * (-len(data) % 512)


def small_tar(text=700):
    return (tar_entry(b"dir/", typeflag=b"5", mode=0o755)
            + tar_entry(b"dir/a.txt", words(text))
            + tar_entry(b"dir/link", typeflag=b"2", link=b"a.txt")
            + b"\0" * 1024)


def huge_tar():
    """The entry announces 8 GiB - 1, only a few bytes follow."""
    return tar_entry(b"huge.bin", words(200), size=0o77777777777)


def newc_entry(name, data=b"", mode=0o100644, ino=1, crc=False, size=None):
    if size is None:
        size = len(data)
    name += b"\0"
    fields = (ino, mode, 1, 1000, 1000, 1700000000, size, 8, 1, 0, 0,
              len(name), sum(data) & 0xFFFFFFFF if crc else 0)
    out = b"070702" if crc else b"070701"
    out += b"".join(b"%08x" % f for f in fields) + name
    out += b"\0" * (-len(out) % 4)
    return out + data + b"\0" * (-len(data) % 4)


def small_cpio(crc=False, text=300):
    return (newc_entry(b"./usr", mode=0o040755, ino=1, crc=crc)
            + newc_entry(b"./usr/file", words(text), ino=2, crc=crc)
            + newc_entry(b"./usr/ln", b"file", mode=0o120777, ino=3, crc=crc)
            + newc_entry(b"TRAILER!!!", mode=0, ino=0, crc=crc))


def odc_entry(name, data=b"", mode=0o100644, ino=1, size=None):
    if size is None:
        size = len(data)
    name += b"\0"
    return (b"070707" + b"%06o" * 7 % (1, ino, mode, 1000, 1000, 1, 0)
            + b"%011o" % 1700000000 + b"%06o" % len(name)
            + b"%011o" % size + name + data)


def crc32(data):
    return zlib.crc32(data) & 0xFFFFFFFF


def le32(v):
    return struct.pack("<I", v & 0xFFFFFFFF)


def le64(v):
    return struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF)


# --------------------------------------------------------------------------
# gzip
# --------------------------------------------------------------------------

def deflate(data, level=9, strategy=zlib.Z_DEFAULT_STRATEGY):
    c = zlib.compressobj(level, zlib.DEFLATED, -15, 9, strategy)
    return c.compress(data) + c.flush()


def stored(data, final=False, length=None):
    n = len(data) if length is None else length
    return bytes([1 if final else 0]) + struct.pack("<HH", n, n ^ 0xFFFF) + data


def gz(data, extra=None, name=None, comment=None, hcrc=None, text=False,
       body=None, crc=None, isize=None):
    flags = ((1 if text else 0) | (2 if hcrc is not None else 0)
             | (4 if extra is not None else 0) | (8 if name is not None else 0)
             | (16 if comment is not None else 0))
    h = b"\x1f\x8b\x08" + bytes([flags]) + le32(1700000000) + b"\x02\x03"
    if extra is not None:
        h += struct.pack("<H", len(extra)) + extra
    if name is not None:
        h += name + b"\0"
    if comment is not None:
        h += comment + b"\0"
    if hcrc is not None:
        h += struct.pack("<H", (crc32(h) ^ hcrc) & 0xFFFF)
    if body is None:
        body = deflate(data)
    return (h + body + le32(crc32(data) if crc is None else crc)
            + le32(len(data) if isize is None else isize))


@seed("gzip.valid__all-optional-fields-two-members")
def _():
    t = small_tar()
    extra = b"AP" + struct.pack("<H", 4) + b"abcd"
    return (gz(t[:900], extra=extra, name=b"a.tar", comment=b"a comment",
               hcrc=0, text=True)
            + gz(t[900:], name=b"second",
                 body=deflate(t[900:], strategy=zlib.Z_FIXED)))


@seed("gzip.boundary__zero-length-fields-and-stored-blocks")
def _():
    c = small_cpio()
    body = (stored(b"") + stored(c[:1]) + stored(c[1:])
            + stored(b"", final=True))
    return (gz(b"", extra=b"", name=b"", comment=b"", hcrc=0,
               body=stored(b"", final=True))
            + gz(c, extra=b"\0", body=body))


@seed("gzip.semantic__wrong-crc-isize-and-header-crc")
def _():
    c = small_cpio(crc=True)
    return (gz(c[:200], name=b"x", hcrc=0x5555, crc=0xDEADBEEF, isize=1)
            + gz(c[200:], crc=0, isize=0))


@seed("gzip.malformed__reserved-block-type-in-second-member")
def _():
    t = small_tar()
    # Non-final stored block, followed by a block of the reserved type 3.
    body = stored(t[600:1200]) + b"\x07" + b"\xff" * 12
    return gz(t[:600], name=b"good") + gz(t[600:], comment=b"bad", body=body)


@seed("gzip.truncated__inside-trailer")
def _():
    return gz(small_tar(), extra=b"ZZ\x02\x00hi")[:-5]


@seed("gzip.oversized__stored-block-65535-and-isize-max")
def _():
    t = huge_tar()
    body = stored(t[:600]) + stored(t[600:], final=True, length=65535)
    return gz(t, name=b"huge.tar", body=body, isize=0xFFFFFFFF)


# --------------------------------------------------------------------------
# bzip2
# --------------------------------------------------------------------------

def bz_set_selectors(raw, value):
    """Overwrite the 15-bit selector count of the first block."""
    bits = bin(int.from_bytes(raw, "big"))[2:].zfill(len(raw) * 8)
    p = 32 + 48 + 32 + 1 + 24
    p += 16 + 16 * bits[p:p + 16].count("1")
    p += 3
    bits = bits[:p] + format(value, "015b") + bits[p + 15:]
    return int(bits, 2).to_bytes(len(raw), "big")


@seed("bzip2.valid__two-streams-levels-1-and-9")
def _():
    t = small_tar(1500)
    return bz2.compress(t[:1000], 1) + bz2.compress(t[1000:], 9)


@seed("bzip2.boundary__empty-stream-then-one-byte-stream")
def _():
    c = small_cpio()
    return (bz2.compress(b"", 9) + bz2.compress(c[:1], 1)
            + bz2.compress(c[1:], 1))


@seed("bzip2.semantic__randomised-bit-set")
def _():
    t = small_tar(1500)
    second = bytearray(bz2.compress(t[1000:], 5))
    second[14] |= 0x80  # obsolete "randomised" flag on an ordinary block
    return bz2.compress(t[:1000], 5) + bytes(second)


@seed("bzip2.malformed__origin-pointer-out-of-range")
def _():
    c = small_cpio()
    second = bytearray(bz2.compress(c[150:], 2))
    second[14] |= 0x7F
    second[15] = 0xFF
    second[16] = 0xFF
    second[17] |= 0x80
    return bz2.compress(c[:150], 2) + bytes(second)


@seed("bzip2.truncated__inside-huffman-data")
def _():
    t = small_tar(1500)
    second = bz2.compress(t[700:], 9)
    return bz2.compress(t[:700], 9) + second[:len(second) * 2 // 3]


@seed("bzip2.oversized__selector-count-32767")
def _():
    t = huge_tar()
    return (bz2.compress(t[:600], 9)
            + bz_set_selectors(bz2.compress(t[600:] + words(300), 9), 32767))


# --------------------------------------------------------------------------
# compress (.Z)
# --------------------------------------------------------------------------

class LzwWriter:
    """Writes codes and tracks the code width the way the decoder does."""

    def __init__(self, maxbits, block):
        self.out = bytearray(b"\x1f\x9d")
        self.out.append(maxbits | (0x80 if block else 0))
        self.maxbits = maxbits
        self.maxcode = 1 << maxbits
        self.first = 257 if block else 256
        self.acc = self.nacc = 0
        self.mark = 0
        self.restart()

    def restart(self):
        self.bits = 9
        self.section_end = 511
        self.section_bits = 0
        self.free = self.first
        self.old = -1

    def put(self, code, width):
        self.acc |= code << self.nacc
        self.nacc += width
        self.section_bits += width
        while self.nacc >= 8:
            self.out.append(self.acc & 0xFF)
            self.acc >>= 8
            self.nacc -= 8

    def emit(self, code):
        self.put(code, self.bits)
        if self.free < self.maxcode and self.old >= 0:
            self.free += 1
        if self.free > self.section_end:
            self.bits += 1
            self.section_bits = 0
            if self.bits == self.maxbits:
                self.section_end = self.maxcode
            else:
                self.section_end = (1 << self.bits) - 1
        self.old = code

    def clear(self):
        self.put(256, self.bits)
        while self.section_bits % (self.bits * 8):
            self.put(0, 1)
        self.mark = len(self.out)
        self.restart()

    def finish(self):
        if self.nacc:
            self.out.append(self.acc & 0xFF)
            self.acc = self.nacc = 0
        return bytes(self.out)


def lzw(data, maxbits=16, block=True, clear_after=None, bad_tail=False):
    """Return (file bytes, offset just after the clear-code padding)."""
    w = LzwWriter(maxbits, block)
    table = {bytes([i]): i for i in range(256)}
    nxt = w.first
    cur = b""
    count = 0
    for i in range(len(data)):
        c = data[i:i + 1]
        if cur + c in table:
            cur += c
            continue
        w.emit(table[cur])
        count += 1
        if count == clear_after:
            w.clear()
            table = {bytes([k]): k for k in range(256)}
            nxt = w.first
        elif nxt < w.maxcode:
            table[cur + c] = nxt
            nxt += 1
        cur = c
    if cur:
        w.emit(table[cur])
    if bad_tail:
        for _unused in range(3):
            w.put((1 << w.bits) - 1, w.bits)
    return w.finish(), w.mark


@seed("compress.valid__block-mode-16-bits-with-clear-code")
def _():
    return lzw(small_tar(4000), clear_after=400)[0]


@seed("compress.boundary__maxbits-9-dictionary-full")
def _():
    return lzw(small_tar(2500), maxbits=9)[0]


@seed("compress.semantic__block-mode-flag-missing")
def _():
    out = bytearray(lzw(words(300), maxbits=12)[0])
    out[2] &= 0x7F  # codes were assigned from 257, the header implies 256
    return bytes(out)


@seed("compress.malformed__code-beyond-dictionary")
def _():
    return lzw(tar_entry(b"a", words(120)), maxbits=14, bad_tail=True)[0]


@seed("compress.truncated__inside-clear-code-padding")
def _():
    out, mark = lzw(small_tar(4000), maxbits=13, clear_after=400)
    return out[:mark - 3]


@seed("compress.oversized__no-block-mode-odc-cpio-size-max")
def _():
    c = odc_entry(b"big", b"\0" * 400, size=0o77777777777)
    return lzw(c, maxbits=16, block=False)[0]


# --------------------------------------------------------------------------
# xz
# --------------------------------------------------------------------------

def vli(n):
    out = bytearray()
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def xz_check(kind, data):
    if kind == 0:
        return b""
    if kind == 1:
        return le32(crc32(data))
    if kind == 10:
        return hashlib.sha256(data).digest()
    raise ValueError("unsupported check")


LZMA2_64K = {"id": lzma.FILTER_LZMA2, "dict_size": 65536}
LZMA2_64K_FLAGS = b"\x21\x01\x08"


def xz_block(data, check=1, filters=None, flags=None, csize=False, usize=None):
    """Return (block bytes, unpadded size, uncompressed size)."""
    filters = filters or [LZMA2_64K]
    flags = flags or [LZMA2_64K_FLAGS]
    raw = lzma.compress(data, format=lzma.FORMAT_RAW, filters=filters)
    bflags = len(flags) - 1
    body = b""
    if csize:
        bflags |= 0x40
        body += vli(len(raw))
    if usize is not None:
        bflags |= 0x80
        body += vli(usize)
    body = bytes([bflags]) + body + b"".join(flags)
    body += b"\0" * (-(len(body) + 1) % 4)
    size = len(body) + 1 + 4
    head = bytes([size // 4 - 1]) + body
    head += le32(crc32(head))
    chk = xz_check(check, data)
    block = head + raw + b"\0" * (-len(raw) % 4) + chk
    return block, len(head) + len(raw) + len(chk), len(data)


def xz_stream(blocks, check=1, records=None):
    """Return (stream bytes, offset of the index)."""
    sflags = bytes([0, check])
    out = b"\xfd7zXZ\0" + sflags + le32(crc32(sflags))
    out += b"".join(b[0] for b in blocks)
    index_at = len(out)
    if records is None:
        records = [(b[1], b[2]) for b in blocks]
    index = b"\0" + vli(len(records))
    for unpadded, usize in records:
        index += vli(unpadded) + vli(usize)
    index += b"\0" * (-len(index) % 4)
    index += le32(crc32(index))
    tail = le32(len(index) // 4 - 1) + sflags
    return out + index + le32(crc32(tail)) + tail + b"YZ", index_at


@seed("xz.valid__delta-x86-sha256-then-padding-and-crc64-stream")
def _():
    t = small_tar()
    filters = [{"id": lzma.FILTER_DELTA, "dist": 4},
               {"id": lzma.FILTER_X86}, LZMA2_64K]
    flags = [b"\x03\x01\x03", b"\x04\x00", LZMA2_64K_FLAGS]
    block = xz_block(t[:1300], 10, filters, flags, csize=True, usize=1300)
    return (xz_stream([block], 10)[0] + b"\0" * 4
            + lzma.compress(t[1300:], format=lzma.FORMAT_XZ,
                            check=lzma.CHECK_CRC64))


@seed("xz.boundary__no-blocks-then-minimum-dictionary-no-check")
def _():
    c = small_cpio()
    filters = [{"id": lzma.FILTER_LZMA2, "dict_size": 4096,
                "lc": 0, "lp": 4, "pb": 4}]
    flags = [b"\x21\x01\x00"]
    blocks = [xz_block(c[:1], 0, filters, flags, usize=1),
              xz_block(c[1:], 0, filters, flags)]
    return xz_stream([], 0)[0] + xz_stream(blocks, 0)[0]


@seed("xz.semantic__index-sizes-contradict-blocks")
def _():
    t = small_tar()
    blocks = [xz_block(t[:800]), xz_block(t[800:])]
    records = [(blocks[0][1], 801), (blocks[1][1] + 4, len(t) - 801)]
    return xz_stream(blocks, 1, records)[0]


@seed("xz.malformed__unknown-filter-id-in-second-block")
def _():
    t = small_tar()
    good = xz_block(t[:1100], usize=1100)
    bad = xz_block(t[1100:], flags=[b"\x3f\x01\x08"])
    return xz_stream([good, bad])[0]


@seed("xz.truncated__inside-index")
def _():
    c = small_cpio(crc=True)
    blocks = [xz_block(c[i:i + 100], 10) for i in range(0, len(c), 100)]
    out, index_at = xz_stream(blocks, 10)
    return out[:index_at + 7]


@seed("xz.oversized__block-header-announces-huge-size")
def _():
    t = huge_tar()
    block = xz_block(t, csize=True, usize=(1 << 62) - 1)
    return xz_stream([block], 1, [(block[1], (1 << 62) - 1)])[0]


# --------------------------------------------------------------------------
# lzma (.lzma, "alone")
# --------------------------------------------------------------------------

def lzma1(data, lc=3, lp=0, pb=2, dict_size=65536):
    """Raw LZMA1 stream, closed by an end-of-payload marker."""
    return lzma.compress(data, format=lzma.FORMAT_RAW, filters=[{
        "id": lzma.FILTER_LZMA1, "dict_size": dict_size,
        "lc": lc, "lp": lp, "pb": pb}])


UNKNOWN = 0xFFFFFFFFFFFFFFFF


def alone(data, lc=3, lp=0, pb=2, dict_size=65536, size=UNKNOWN,
          announced_dict=None):
    return (bytes([(pb * 5 + lp) * 9 + lc])
            + le32(announced_dict or dict_size) + le64(size)
            + lzma1(data, lc, lp, pb, dict_size))


@seed("lzma.valid__unknown-size-lc0-lp2-pb0")
def _():
    return alone(small_tar(), lc=0, lp=2, pb=0, dict_size=1 << 16)


@seed("lzma.boundary__dictionary-4096-exact-size")
def _():
    c = small_cpio()
    return alone(c, dict_size=4096, size=len(c))


@seed("lzma.semantic__announced-size-smaller-than-data")
def _():
    t = small_tar()
    return alone(t, dict_size=1 << 20, size=1000)


@seed("lzma.malformed__range-coder-first-byte-nonzero")
def _():
    out = bytearray(alone(small_cpio(), dict_size=1 << 18))
    out[13] = 0xFF
    return bytes(out)


@seed("lzma.truncated__inside-compressed-data")
def _():
    out = alone(small_tar(1500), lc=4, lp=0, pb=0, dict_size=1 << 23)
    return out[:13 + (len(out) - 13) // 2]


@seed("lzma.oversized__size-256gib-dictionary-64mib")
def _():
    return alone(huge_tar(), size=(1 << 38) - 1, announced_dict=1 << 26)


# --------------------------------------------------------------------------
# lzip
# --------------------------------------------------------------------------

def lzip(data, version=1, log2=16, fraction=0, dict_size=4096, crc=None,
         usize=None, msize=None, body=None):
    if body is None:
        body = lzma1(data, dict_size=dict_size)
    out = b"LZIP" + bytes([version, (fraction << 5) | log2]) + body
    out += le32(crc32(data) if crc is None else crc)
    out += le64(len(data) if usize is None else usize)
    if version == 1:
        out += le64(len(out) + 8 if msize is None else msize)
    return out


@seed("lzip.valid__two-members-fractional-dictionary")
def _():
    t = small_tar()
    return (lzip(t[:1000], log2=16, fraction=4)
            + lzip(t[1000:], log2=20, fraction=7))


@seed("lzip.boundary__version-0-minimum-dictionary")
def _():
    return lzip(small_cpio(), version=0, log2=12)


@seed("lzip.semantic__wrong-member-size-after-empty-member")
def _():
    t = small_tar()
    return (lzip(b"") + lzip(t[:1024], msize=27)
            + lzip(t[1024:], crc=0x12345678))


@seed("lzip.malformed__corrupt-lzma-stream-in-second-member")
def _():
    t = small_tar()
    body = bytearray(lzma1(t[700:], dict_size=4096))
    for i in range(len(body) // 2, min(len(body) // 2 + 16, len(body))):
        body[i] ^= 0xA5
    return lzip(t[:700]) + lzip(t[700:], body=bytes(body))


@seed("lzip.truncated__inside-version-1-trailer")
def _():
    return lzip(small_cpio(crc=True), log2=18)[:-9]


@seed("lzip.oversized__dictionary-128mib-data-size-max")
def _():
    return lzip(huge_tar(), log2=27, usize=(1 << 63) - 1, msize=(1 << 51))


# --------------------------------------------------------------------------
# lz4
# --------------------------------------------------------------------------

def xxh32(data, seed_value=0):
    p1, p2, p3 = 2654435761, 2246822519, 3266489917
    p4, p5 = 668265263, 374761393
    mask = 0xFFFFFFFF

    def rotl(x, r):
        return ((x << r) | (x >> (32 - r))) & mask

    n = len(data)
    pos = 0
    if n >= 16:
        v = [(seed_value + p1 + p2) & mask, (seed_value + p2) & mask,
             seed_value & mask, (seed_value - p1) & mask]
        while pos + 16 <= n:
            lanes = struct.unpack_from("<4I", data, pos)
            for i in range(4):
                v[i] = rotl((v[i] + lanes[i] * p2) & mask, 13) * p1 & mask
            pos += 16
        h = (rotl(v[0], 1) + rotl(v[1], 7) + rotl(v[2], 12)
             + rotl(v[3], 18)) & mask
    else:
        h = (seed_value + p5) & mask
    h = (h + n) & mask
    while pos + 4 <= n:
        k = struct.unpack_from("<I", data, pos)[0]
        h = rotl((h + k * p3) & mask, 17) * p4 & mask
        pos += 4
    while pos < n:
        h = rotl((h + data[pos] * p5) & mask, 11) * p1 & mask
        pos += 1
    h ^= h >> 15
    h = h * p2 & mask
    h ^= h >> 13
    h = h * p3 & mask
    return h ^ (h >> 16)


def lz4_length(n):
    """Extension bytes for a length nibble of 15."""
    if n < 15:
        return b""
    n -= 15
    return b"\xff" * (n // 255) + bytes([n % 255])


def lz4_sequence(literals, offset=0, match=0):
    lit = len(literals)
    token = min(lit, 15) << 4
    if match:
        token |= min(match - 4, 15)
    out = bytes([token]) + lz4_length(lit) + literals
    if match:
        out += struct.pack("<H", offset) + lz4_length(match - 4)
    return out


def lz4_block(data, prefix=b""):
    buf = prefix + data
    start = len(prefix)
    n = len(buf)
    table = {}
    for i in range(max(0, start - 3)):
        table[buf[i:i + 4]] = i
    out = bytearray()
    i = anchor = start
    while i < n - 12:
        key = buf[i:i + 4]
        cand = table.get(key)
        table[key] = i
        if cand is None or i - cand > 65535:
            i += 1
            continue
        m = 4
        while i + m < n - 5 and buf[cand + m] == buf[i + m]:
            m += 1
        out += lz4_sequence(buf[anchor:i], i - cand, m)
        i += m
        anchor = i
    out += lz4_sequence(buf[anchor:])
    return bytes(out)


def lz4_frame(parts, bd=4, linked=False, block_sum=False, csize=None,
              content_sum=None, end=True):
    """parts: bytes (compressed), or a tuple (size word, payload) used as is.

    content_sum: None for no checksum, otherwise a value XORed into it.
    """
    flg = 0x40
    flg |= 0 if linked else 0x20
    flg |= 0x10 if block_sum else 0
    flg |= 0x08 if csize is not None else 0
    flg |= 0x04 if content_sum is not None else 0
    desc = bytes([flg, bd << 4])
    if csize is not None:
        desc += le64(csize)
    out = le32(0x184D2204) + desc + bytes([(xxh32(desc) >> 8) & 0xFF])
    content = b""
    for part in parts:
        if isinstance(part, tuple):
            word, payload = part
            if word & 0x80000000:
                content += payload
        else:
            payload = lz4_block(part, content[-65535:] if linked else b"")
            word = len(payload)
            content += part
        out += le32(word) + payload
        if block_sum:
            out += le32(xxh32(payload))
    if end:
        out += le32(0)
        if content_sum is not None:
            out += le32(xxh32(content) ^ content_sum)
    return out


def lz4_legacy(parts):
    out = le32(0x184C2102)
    for part in parts:
        block = lz4_block(part)
        out += le32(len(block)) + block
    return out


def lz4_skippable(data, number=0):
    return le32(0x184D2A50 + number) + le32(len(data)) + data


@seed("lz4.valid__linked-blocks-skippable-frame-legacy-stream")
def _():
    t = small_tar(1500)
    a, b, c = t[:700], t[700:1400], t[1400:2000]
    rest = t[2000:]
    return (lz4_frame([a, b, (0x80000000 | len(c), c)], linked=True,
                      block_sum=True, csize=2000, content_sum=0)
            + lz4_skippable(b"user data", 5)
            + lz4_legacy([rest]))


@seed("lz4.boundary__block-decodes-to-exactly-64kib")
def _():
    t = small_tar()
    t += b"\0" * (65536 - len(t))
    return (lz4_frame([], content_sum=0) + lz4_skippable(b"", 15)
            + lz4_frame([t, (0x80000001, b"\0")], bd=4, content_sum=0))


@seed("lz4.semantic__wrong-content-checksum-and-size")
def _():
    c = small_cpio()
    return lz4_frame([c[:256], c[256:]], bd=5, csize=3,
                     content_sum=0xFFFFFFFF)


@seed("lz4.malformed__match-offset-before-start")
def _():
    t = small_tar()
    bad = (lz4_sequence(t[1024:1034], offset=0xFFF0, match=40)
           + lz4_sequence(b"12345"))
    return lz4_frame([t[:1024], (len(bad), bad)], bd=6, block_sum=True)


@seed("lz4.truncated__inside-second-legacy-block")
def _():
    t = small_tar(1500)
    out = lz4_legacy([t[:1024], t[1024:]])
    return out[:8 + len(lz4_block(t[:1024])) + 4 + 200]


@seed("lz4.oversized__stored-block-4mib-content-size-max")
def _():
    t = huge_tar()
    return lz4_frame([t[:600], (0x80000000 | (4 << 20), t[600:])], bd=7,
                     csize=UNKNOWN, end=False)


# --------------------------------------------------------------------------
# uu
# --------------------------------------------------------------------------

def uu_lines(data, step=45, backtick=True):
    return [binascii.b2a_uu(data[i:i + step], backtick=backtick)
            for i in range(0, len(data), step)]


def b64_lines(data, step=48):
    return [base64.b64encode(data[i:i + step]) + b"\n"
            for i in range(0, len(data), step)]


@seed("uu.valid__mail-headers-base64-of-gzip-tar")
def _():
    body = b"".join(b64_lines(gz(small_tar(), name=b"a.tar")))
    return (b"From: user@example.com\nSubject: archive\n\n"
            b"begin-base64 644 a.tar.gz\n" + body + b"====\n")


@seed("uu.boundary__crlf-line-lengths-45-1-and-0")
def _():
    c = small_cpio()
    lines = uu_lines(c[:90], 45) + uu_lines(c[90:93], 1)
    lines += uu_lines(c[93:], 44)
    out = b"begin 000 a\n" + b"".join(lines) + b"`\nend\n"
    return out.replace(b"\n", b"\r\n")


@seed("uu.semantic__line-length-smaller-than-line")
def _():
    lines = uu_lines(words(400), 45, backtick=False)
    # Announce 30 and 1 bytes for lines that carry 45 encoded bytes.
    lines[3] = bytes([32 + 30]) + lines[3][1:]
    lines[5] = bytes([32 + 1]) + lines[5][1:]
    return b"begin 777 notes.txt\n" + b"".join(lines) + b" \nend\n"


@seed("uu.malformed__illegal-character-after-first-section")
def _():
    t = small_tar()
    first = (b"begin 644 part1\n" + b"".join(uu_lines(t[:900]))
             + b"`\nend\n")
    lines = uu_lines(t[900:])
    lines[4] = lines[4][:9] + b"~\x7f" + lines[4][11:]
    return first + b"begin 644 part2\n" + b"".join(lines) + b"`\nend\n"


@seed("uu.truncated__inside-base64-quad")
def _():
    body = b"".join(b64_lines(small_cpio(crc=True), 57))
    cut = 77 * 5 + 30
    return b"begin-base64 600 a.cpio\n" + body[:cut]


@seed("uu.oversized__line-announces-63-bytes")
def _():
    lines = uu_lines(huge_tar())
    lines.append(b"_" + b"86)C\n")  # '_' is 63, the line holds 3 bytes
    return b"begin 644 huge.tar\n" + b"".join(lines) + b"`\nend\n"


# --------------------------------------------------------------------------
# rpm
# --------------------------------------------------------------------------

def rpm_lead(major=3, kind=0, name=b"pkg-1.0-1"):
    return (b"\xed\xab\xee\xdb" + bytes([major, 0])
            + struct.pack(">HH", kind, 1) + name.ljust(66, b"\0")
            + struct.pack(">HH", 1, 5) + b"\0" * 16)


def rpm_header(entries, pad=False, magic=b"\x8e\xad\xe8\x01",
               nindex=None, hsize=None):
    """entries: list of (tag, type, count, value bytes)."""
    align = {3: 2, 4: 4, 5: 8}
    index = b""
    store = b""
    for tag, kind, count, value in entries:
        store += b"\0" * (-len(store) % align.get(kind, 1))
        index += struct.pack(">IIII", tag, kind, len(store), count)
        store += value
    out = magic + b"\0" * 4
    out += struct.pack(">II", len(entries) if nindex is None else nindex,
                       len(store) if hsize is None else hsize)
    out += index + store
    if pad:
        out += b"\0" * (-len(out) % 8)
    return out


def rpm_main_entries(compressor):
    return [
        (1000, 6, 1, b"pkg\0"),
        (1001, 6, 1, b"1.0\0"),
        (1002, 6, 1, b"1\0"),
        (1004, 9, 1, b"A small package\0"),
        (1009, 4, 1, struct.pack(">I", 300)),
        (1021, 6, 1, b"linux\0"),
        (1022, 6, 1, b"noarch\0"),
        (1117, 8, 2, b"file\0ln\0"),
        (1124, 6, 1, b"cpio\0"),
        (1125, 6, 1, compressor + b"\0"),
        (1126, 6, 1, b"9\0"),
    ]


def rpm_signature(main, payload, **kw):
    signed = main + payload
    return rpm_header([
        (269, 6, 1, hashlib.sha1(main).hexdigest().encode() + b"\0"),
        (1000, 4, 1, struct.pack(">I", len(signed))),
        (1004, 7, 16, hashlib.md5(signed).digest()),
    ], pad=True, **kw)


@seed("rpm.valid__binary-package-gzip-cpio")
def _():
    payload = gz(small_cpio())
    main = rpm_header(rpm_main_entries(b"gzip"))
    return rpm_lead() + rpm_signature(main, payload) + main + payload


@seed("rpm.boundary__source-package-empty-headers-bzip2")
def _():
    empty = rpm_header([])
    return (rpm_lead(kind=1, name=b"n" * 65) + empty + empty
            + bz2.compress(small_cpio(crc=True)))


@seed("rpm.semantic__compressor-tag-and-digest-contradict-xz-payload")
def _():
    payload = lzma.compress(small_cpio(), format=lzma.FORMAT_XZ,
                            check=lzma.CHECK_CRC32)
    entries = rpm_main_entries(b"bzip2")
    main = bytearray(rpm_header(entries))
    # The first index entry points outside the store and has a huge count.
    struct.pack_into(">II", main, 16 + 8, 0x7FFFFFFF, 0xFFFF)
    signature = rpm_signature(b"other header", b"other payload")
    return rpm_lead(major=4) + signature + bytes(main) + payload


@seed("rpm.malformed__bad-signature-header-magic")
def _():
    payload = gz(small_cpio())
    main = rpm_header(rpm_main_entries(b"gzip"))
    signature = rpm_signature(main, payload, magic=b"\x8e\xad\xe9\x01")
    return rpm_lead() + signature + main + payload


@seed("rpm.truncated__inside-main-header-store")
def _():
    payload = alone(small_cpio(), dict_size=1 << 20)
    entries = rpm_main_entries(b"lzma")
    main = rpm_header(entries)
    front = rpm_lead() + rpm_signature(main, payload)
    return front + main[:16 + 16 * len(entries) + 20]


@seed("rpm.oversized__main-header-counts-max")
def _():
    payload = gz(small_cpio())
    entries = rpm_main_entries(b"gzip")
    good = rpm_header(entries)
    main = rpm_header(entries, nindex=0xFFFFFFFF, hsize=0xFFFFFFFF)
    return rpm_lead() + rpm_signature(good, payload) + main + payload


# --------------------------------------------------------------------------

def main():
    if len(sys.argv) != 2:
        print("usage: gen.py OUTPUT_DIRECTORY", file=sys.stderr)
        return 2
    outdir = sys.argv[1]
    written = 0
    for name, func in SEEDS:
        try:
            data = func()
            if len(data) >= 65536:
                raise ValueError("seed too large: %d bytes" % len(data))
            with open(os.path.join(outdir, name), "wb") as f:
                f.write(data)
            written += 1
        except Exception as exc:
            print("%s: %s: %s" % (name, type(exc).__name__, exc),
                  file=sys.stderr)
    print("%d of %d seeds written" % (written, len(SEEDS)))
    return 0 if written else 1


if __name__ == "__main__":
    sys.exit(main())
```