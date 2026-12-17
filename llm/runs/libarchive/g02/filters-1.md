```python
#!/usr/bin/env python3
"""Generate deterministic seed files for fuzzing libarchive's read filters."""

import base64
import bz2
import hashlib
import lzma
import os
import random
import re
import struct
import sys
import tarfile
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

TEXT = b"The quick brown fox jumps over the lazy dog. 0123456789\n"


def noise(n, key=1):
    return random.Random(key).randbytes(n)


def pad(data, n):
    return data + b"\0" * (-len(data) % n)


def tar_member(name, data=b"", fmt=tarfile.USTAR_FORMAT, size=None,
               kind=tarfile.REGTYPE, link="", pax=None):
    ti = tarfile.TarInfo(name)
    ti.size = len(data) if size is None else size
    ti.mode = 0o644
    ti.mtime = 1000000000
    ti.uname = ti.gname = "user"
    ti.type = kind
    ti.linkname = link
    if pax:
        ti.pax_headers = pax
    return ti.tobuf(fmt, "utf-8", "surrogateescape") + pad(data, 512)


def tar_small():
    return (tar_member("a.txt", TEXT) +
            tar_member("link", kind=tarfile.SYMTYPE, link="a.txt") +
            bytes(1024))


def tar_gnu():
    return (tar_member("dir/" + "n" * 120, TEXT * 2, tarfile.GNU_FORMAT) +
            bytes(1024))


def tar_pax():
    return (tar_member("p\u00e4x.txt", TEXT, tarfile.PAX_FORMAT,
                       pax={"comment": "seed", "atime": "1000000000.5"}) +
            bytes(1024))


def tar_noise(n=700, key=2):
    return tar_member("noise.bin", noise(n, key)) + bytes(1024)


def tar_huge(tail=TEXT, gnu=False):
    """A tar member that announces far more data than follows."""
    if gnu:
        head = tar_member("huge", fmt=tarfile.GNU_FORMAT, size=1 << 62)
    else:
        head = tar_member("huge", size=8 ** 11 - 1)
    return head + tail


def cpio_odc(files):
    out = b""
    for ino, (name, data) in enumerate(files + [("TRAILER!!!", b"")], 1):
        raw = name.encode() + b"\0"
        out += b"070707" + b"".join(
            b"%06o" % v for v in (1, ino, 0o100644, 0, 0, 1, 0))
        out += b"%011o%06o%011o" % (1000000000, len(raw), len(data))
        out += raw + data
    return out


def cpio_newc(files, crc=False):
    out = b""
    for ino, (name, data) in enumerate(files + [("TRAILER!!!", b"")], 1):
        raw = name.encode() + b"\0"
        check = sum(data) & 0xFFFFFFFF if crc else 0
        fields = (ino, 0o100644, 0, 0, 1, 1000000000, len(data),
                  0, 1, 0, 0, len(raw), check)
        head = (b"070702" if crc else b"070701")
        head += b"".join(b"%08X" % v for v in fields)
        out += pad(head + raw, 4) + pad(data, 4)
    return out


CPIO_FILES = [("usr/share/a.txt", TEXT), ("usr/share/b.txt", TEXT * 2)]


# --------------------------------------------------------------------------
# gzip
# --------------------------------------------------------------------------

def deflate(data, level=9):
    c = zlib.compressobj(level, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


def stored(data, final=False, length=None):
    n = len(data) if length is None else length
    return struct.pack("<BHH", int(final), n, n ^ 0xFFFF) + data


def gz(data, body=None, extra=None, name=None, comment=None, hcrc=False,
       crc=None, isize=None):
    flags = ((2 if hcrc else 0) | (4 if extra is not None else 0) |
             (8 if name is not None else 0) |
             (16 if comment is not None else 0))
    head = struct.pack("<BBBBIBB", 0x1F, 0x8B, 8, flags, 1000000000, 2, 3)
    if extra is not None:
        head += struct.pack("<H", len(extra)) + extra
    if name is not None:
        head += name + b"\0"
    if comment is not None:
        head += comment + b"\0"
    if hcrc:
        head += struct.pack("<H", zlib.crc32(head) & 0xFFFF)
    if body is None:
        body = deflate(data)
    crc = zlib.crc32(data) if crc is None else crc
    isize = len(data) if isize is None else isize
    return head + body + struct.pack("<II", crc, isize & 0xFFFFFFFF)


@seed("gzip.valid__all-optional-fields-two-members")
def _():
    t = tar_small()
    sub = b"AP" + struct.pack("<H", 4) + b"seed"
    return (gz(t[:700], extra=sub, name=b"a.tar", comment=b"a comment",
               hcrc=True) + gz(t[700:], name=b"b.tar"))


@seed("gzip.boundary__24-nested-layers-empty-fields")
def _():
    t = tar_small()
    body = stored(b"") + stored(t[:1]) + stored(t[1:], True)
    data = gz(t, body=body, extra=b"", name=b"", comment=b"")
    for _i in range(23):
        data = gz(data, extra=b"", name=b"")
    return data


@seed("gzip.semantic__wrong-crc-and-isize-then-member")
def _():
    t = tar_gnu()
    return (gz(t[:600], hcrc=True, crc=0x12345678, isize=3) +
            gz(t[600:], comment=b"second"))


@seed("gzip.malformed__reserved-deflate-block-type")
def _():
    t = tar_small()
    return gz(t, body=stored(t[:1024]) + b"\x07" + deflate(t[1024:]))


@seed("gzip.truncated__inside-dynamic-huffman-data")
def _():
    rnd = random.Random(5)
    text = bytes(rnd.choice(b"etaoin shrdlu") for _i in range(1500))
    data = gz(cpio_odc([("text", text), ("b", TEXT)]), name=b"x.cpio")
    return data[:len(data) * 2 // 3]


@seed("gzip.oversized__stored-block-65535-and-huge-tar-size")
def _():
    t = tar_huge(gnu=True)
    return gz(t, body=stored(t, True, length=65535), isize=0xFFFFFFFF)


# --------------------------------------------------------------------------
# bzip2
# --------------------------------------------------------------------------

@seed("bzip2.valid__two-streams-level-1-and-9")
def _():
    t = tar_pax()
    return bz2.compress(t[:900], 1) + bz2.compress(t[900:], 9)


@seed("bzip2.boundary__empty-stream-then-full-block-plus-one")
def _():
    # A level 1 block holds 100000 - 19 bytes; the data has no byte runs.
    data = (b"abcdefg" * 15000)[:99982]
    return bz2.compress(b"", 9) + bz2.compress(data, 1)


@seed("bzip2.semantic__randomised-flag-on-plain-block")
def _():
    data = bytearray(bz2.compress(tar_noise(), 9))
    data[14] |= 0x80  # "BZh9" + block magic (6) + block CRC (4)
    return bytes(data)


@seed("bzip2.malformed__second-stream-bad-origin-pointer")
def _():
    t = tar_small()
    second = bytearray(bz2.compress(t[512:], 5))
    second[14] |= 0x7F
    second[15] = second[16] = 0xFF
    second[17] |= 0x80
    return bz2.compress(t[:512], 5) + bytes(second)


@seed("bzip2.truncated__inside-second-stream")
def _():
    c = cpio_newc([("noise", noise(900, 7)), ("t", TEXT)])
    second = bz2.compress(c[200:], 9)
    return bz2.compress(c[:200], 9) + second[:len(second) // 2]


@seed("bzip2.oversized__tar-size-8g-with-long-zero-runs")
def _():
    return bz2.compress(tar_huge(bytes(500000)), 9)


# --------------------------------------------------------------------------
# compress (.Z)
# --------------------------------------------------------------------------

class Lzw:
    """LZW writer that tracks the state of libarchive's decoder."""

    def __init__(self, maxbits=16, block=True):
        self.maxbits = maxbits
        self.maxcode = 1 << maxbits
        self.base = 257 if block else 256
        self.out = bytearray([0x1F, 0x9D, maxbits | (0x80 if block else 0)])
        self.acc = self.nacc = 0
        self.reset()

    def reset(self):
        self.bits = 9
        self.end = 511
        self.free = self.base
        self.old = False
        self.section = 0

    def byte(self, value):
        self.out.append(value)
        self.section += 1

    def put(self, code):
        self.acc |= code << self.nacc
        self.nacc += self.bits
        while self.nacc >= 8:
            self.byte(self.acc & 0xFF)
            self.acc >>= 8
            self.nacc -= 8

    def code(self, code):
        self.put(code)
        if self.old and self.free < self.maxcode:
            self.free += 1
        self.old = True
        if self.free > self.end:
            self.bits += 1
            self.section = 0
            self.end = (self.maxcode if self.bits == self.maxbits
                        else (1 << self.bits) - 1)

    def flush(self):
        if self.nacc:
            self.byte(self.acc & 0xFF)
        self.acc = self.nacc = 0

    def clear(self):
        self.put(256)
        self.flush()
        while self.section % self.bits:
            self.byte(0)
        self.reset()

    def encode(self, data):
        """Encode data; call only on a fresh or just cleared dictionary."""
        table = {}
        nxt = self.base
        cur = data[0]
        for c in data[1:]:
            hit = table.get((cur, c))
            if hit is not None:
                cur = hit
                continue
            self.code(cur)
            if nxt < self.maxcode:
                table[(cur, c)] = nxt
                nxt += 1
            cur = c
        self.code(cur)

    def done(self):
        self.flush()
        return bytes(self.out)


@seed("compress.valid__block-mode-16-bits-with-clear-codes")
def _():
    t = tar_noise(900)
    z = Lzw(16)
    z.encode(t[:1000])
    z.clear()
    z.encode(t[1000:1300])
    z.clear()
    z.encode(t[1300:])
    return z.done()


@seed("compress.boundary__maxbits-9-full-table")
def _():
    z = Lzw(9)
    z.encode(tar_noise(800, 3))
    return z.done()


@seed("compress.semantic__code-beyond-next-free-entry")
def _():
    z = Lzw(12, block=False)
    z.encode(tar_small())
    z.code(min(z.free + 1, (1 << z.bits) - 1))
    for c in TEXT:
        z.code(c)
    return z.done()


@seed("compress.malformed__maxbits-3-below-minimum")
def _():
    z = Lzw(3)
    z.encode(cpio_odc(CPIO_FILES))
    return z.done()


@seed("compress.truncated__inside-10-bit-codes")
def _():
    z = Lzw(14)
    z.encode(cpio_newc([("noise", noise(900, 9))]))
    return z.done()[:601]


@seed("compress.oversized__tar-size-8g-with-kwkwk-run")
def _():
    z = Lzw(16)
    z.encode(tar_huge(bytes(400000)))
    return z.done()


# --------------------------------------------------------------------------
# xz
# --------------------------------------------------------------------------

def le32(v):
    return struct.pack("<I", v & 0xFFFFFFFF)


def vli(n):
    out = bytearray()
    while n >= 0x80:
        out.append(n & 0x7F | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def lzma2_raw(data):
    return lzma.compress(data, lzma.FORMAT_RAW, filters=[
        {"id": lzma.FILTER_LZMA2, "dict_size": 65536}])


def lzma2_chunks(chunks):
    out = b""
    for i, c in enumerate(chunks):
        out += struct.pack(">BH", 1 if i == 0 else 2, len(c) - 1) + c
    return out + b"\0"


F_LZMA2 = 0x21
F_DELTA = 0x03


def xz_check(kind, data):
    if kind == 0:
        return b""
    if kind == 1:
        return le32(zlib.crc32(data))
    if kind == 10:
        return hashlib.sha256(data).digest()
    raise ValueError("check type")


def xz_block(data, packed=None, check=1, filters=((F_LZMA2, b"\x08"),),
             usize=None, sizes=True):
    """Return (block bytes, unpadded size, uncompressed size)."""
    packed = lzma2_raw(data) if packed is None else packed
    head = bytes([(len(filters) - 1) | (0xC0 if sizes else 0)])
    if sizes:
        head += vli(len(packed))
        head += vli(len(data) if usize is None else usize)
    for fid, props in filters:
        head += vli(fid) + vli(len(props)) + props
    head = head + b"\0" * (-(len(head) + 1) % 4)
    head = bytes([(len(head) + 5) // 4 - 1]) + head
    head += le32(zlib.crc32(head))
    tail = xz_check(check, data)
    return (head + pad(packed, 4) + tail,
            len(head) + len(packed) + len(tail), len(data))


def xz_stream(blocks, check=1, records=None, count=None):
    flags = bytes([0, check])
    out = b"\xfd7zXZ\0" + flags + le32(zlib.crc32(flags))
    out += b"".join(b[0] for b in blocks)
    if records is None:
        records = [(b[1], b[2]) for b in blocks]
    index = b"\0" + vli(len(records) if count is None else count)
    index += b"".join(vli(a) + vli(b) for a, b in records)
    index = pad(index, 4)
    index += le32(zlib.crc32(index))
    back = le32(len(index) // 4 - 1) + flags
    return out + index + le32(zlib.crc32(back)) + back + b"YZ"


@seed("xz.valid__delta-x86-arm-filters-stream-padding")
def _():
    t = tar_noise(400)
    one = lzma.compress(t[:800], lzma.FORMAT_XZ, lzma.CHECK_SHA256, filters=[
        {"id": lzma.FILTER_DELTA, "dist": 4},
        {"id": lzma.FILTER_X86},
        {"id": lzma.FILTER_LZMA2, "dict_size": 65536}])
    two = lzma.compress(t[800:], lzma.FORMAT_XZ, lzma.CHECK_CRC64, filters=[
        {"id": lzma.FILTER_ARM},
        {"id": lzma.FILTER_LZMA2, "dict_size": 1 << 20, "lc": 0, "lp": 2}])
    return one + bytes(4) + two + bytes(8)


@seed("xz.boundary__no-blocks-empty-block-one-byte-chunks")
def _():
    t = tar_small()
    small = ((F_LZMA2, b"\0"),)  # 4 KiB, the smallest dictionary
    chunks = lzma2_chunks([t[:1], t[1:2], t[2:]])
    return xz_stream([]) + xz_stream([
        xz_block(b"", b"\0", filters=small),
        xz_block(t, chunks, filters=small)])


@seed("xz.semantic__index-sizes-do-not-match-blocks")
def _():
    t = tar_gnu()
    blocks = [xz_block(t[:1000], check=10), xz_block(t[1000:], check=10)]
    records = [(blocks[0][1] + 4, 999), (blocks[1][1], blocks[1][2] + 1)]
    return xz_stream(blocks, check=10, records=records)


@seed("xz.malformed__delta-as-last-filter")
def _():
    t = tar_small()
    bad = ((F_LZMA2, b"\x08"), (F_DELTA, b"\0"))
    return xz_stream([xz_block(t[:512]), xz_block(t[512:], filters=bad)])


@seed("xz.truncated__inside-second-block-no-check")
def _():
    c = cpio_newc([("noise", noise(800, 11)), ("t", TEXT)], crc=True)
    first = xz_block(c[:300], check=0, sizes=False)
    second = xz_block(c[300:], check=0, sizes=False)
    data = xz_stream([first, second], check=0)
    return data[:12 + len(first[0]) + len(second[0]) // 2]


@seed("xz.oversized__256m-dictionary-huge-size-and-index-count")
def _():
    t = tar_small()
    big = ((F_LZMA2, b"\x20"),)  # 256 MiB dictionary
    return xz_stream([xz_block(t, filters=big, usize=1 << 62)],
                     records=[(1 << 40, 1 << 61)], count=1 << 40)


# --------------------------------------------------------------------------
# lzma (alone)
# --------------------------------------------------------------------------

def lzma_alone(data, dict_size=65536, lc=3, lp=0, pb=2, size=None,
               head_dict=None, props=None):
    raw = lzma.compress(data, lzma.FORMAT_ALONE, filters=[
        {"id": lzma.FILTER_LZMA1, "dict_size": dict_size,
         "lc": lc, "lp": lp, "pb": pb}])
    head = struct.pack(
        "<BIQ",
        (pb * 5 + lp) * 9 + lc if props is None else props,
        dict_size if head_dict is None else head_dict,
        0xFFFFFFFFFFFFFFFF if size is None else size)
    return head + raw[13:]


@seed("lzma.valid__lc0-lp2-pb0-end-marker")
def _():
    return lzma_alone(tar_pax(), lc=0, lp=2, pb=0)


@seed("lzma.boundary__smallest-odd-dictionary-3m")
def _():
    return lzma_alone(cpio_odc(CPIO_FILES), head_dict=0x00300000)


@seed("lzma.semantic__declared-size-shorter-than-data")
def _():
    t = tar_small()
    return lzma_alone(t, size=len(t) - 1025)


@seed("lzma.malformed__lc4-lp4-illegal-properties")
def _():
    return lzma_alone(tar_small(), props=(2 * 5 + 4) * 9 + 4)


@seed("lzma.truncated__inside-range-coded-data")
def _():
    data = lzma_alone(tar_noise(1000, 13), dict_size=4096)
    return data[:len(data) // 2]


@seed("lzma.oversized__size-2-to-40-dictionary-128m")
def _():
    return lzma_alone(tar_huge(gnu=True), size=1 << 40, head_dict=1 << 27)


# --------------------------------------------------------------------------
# lzip
# --------------------------------------------------------------------------

def lzip(data, version=1, dict_byte=16, size=None, member=None, trailer=True):
    body = lzma_alone(data, dict_size=4096)[13:]
    out = b"LZIP" + bytes([version, dict_byte]) + body
    if not trailer:
        return out
    out += struct.pack("<IQ", zlib.crc32(data),
                       len(data) if size is None else size)
    if version >= 1:
        out += struct.pack("<Q", len(out) + 8 if member is None else member)
    return out


@seed("lzip.valid__two-members-fractional-dictionary")
def _():
    t = tar_gnu()
    return lzip(t[:777], dict_byte=16 | 3 << 5) + lzip(t[777:], dict_byte=20)


@seed("lzip.boundary__version-0-empty-and-one-byte-members")
def _():
    t = tar_small()
    return (lzip(b"", version=0, dict_byte=12) +
            lzip(t[:1], version=0, dict_byte=12) +
            lzip(t[1:], version=0, dict_byte=12))


@seed("lzip.semantic__wrong-member-size-in-trailer")
def _():
    c = cpio_newc(CPIO_FILES)
    return lzip(c[:250], member=99) + lzip(c[250:])


@seed("lzip.malformed__missing-trailer-before-next-member")
def _():
    t = tar_small()
    return lzip(t[:600], trailer=False) + lzip(t[600:])


@seed("lzip.truncated__inside-trailer")
def _():
    return lzip(tar_noise(300, 15))[:-11]


@seed("lzip.oversized__data-size-2-to-62-dictionary-256m")
def _():
    return lzip(tar_huge(), dict_byte=28, size=1 << 62, member=1 << 62)


# --------------------------------------------------------------------------
# lz4
# --------------------------------------------------------------------------

M32 = 0xFFFFFFFF
P1, P2, P3, P4, P5 = (2654435761, 2246822519, 3266489917, 668265263,
                      374761393)


def rotl(v, n):
    v &= M32
    return (v << n | v >> (32 - n)) & M32


def xxh32(data, start=0):
    n = len(data)
    i = 0
    if n >= 16:
        v = [(start + P1 + P2) & M32, (start + P2) & M32, start,
             (start - P1) & M32]
        while i + 16 <= n:
            for k, w in enumerate(struct.unpack_from("<4I", data, i)):
                v[k] = rotl(v[k] + w * P2, 13) * P1 & M32
            i += 16
        h = rotl(v[0], 1) + rotl(v[1], 7) + rotl(v[2], 12) + rotl(v[3], 18)
    else:
        h = start + P5
    h = (h + n) & M32
    while i + 4 <= n:
        w = struct.unpack_from("<I", data, i)[0]
        h = rotl(h + w * P3, 17) * P4 & M32
        i += 4
    while i < n:
        h = rotl(h + data[i] * P5, 11) * P1 & M32
        i += 1
    h = (h ^ h >> 15) * P2 & M32
    h = (h ^ h >> 13) * P3 & M32
    return h ^ h >> 16


def lz4_sequence(lit, offset=0, match=0):
    def extend(n):
        n -= 15
        return b"" if n < 0 else b"\xff" * (n // 255) + bytes([n % 255])

    ml = match - 4 if match else 0
    out = bytes([min(len(lit), 15) << 4 | min(ml, 15)])
    out += extend(len(lit)) + lit
    if match:
        out += struct.pack("<H", offset) + extend(ml)
    return out


def lz4_block(data, prefix=b""):
    buf = prefix + data
    n = len(buf)
    table = {buf[k:k + 4]: k for k in range(max(0, len(prefix) - 3))}
    i = anchor = len(prefix)
    out = bytearray()
    while i <= n - 12:
        key = buf[i:i + 4]
        c = table.get(key)
        table[key] = i
        if c is None or i - c > 65535:
            i += 1
            continue
        m = 4
        while i + m < n - 5 and buf[c + m] == buf[i + m]:
            m += 1
        out += lz4_sequence(buf[anchor:i], i - c, m)
        i += m
        anchor = i
    return bytes(out + lz4_sequence(buf[anchor:]))


def lz4_head(flg, bd, size=None):
    desc = bytes([flg, bd])
    if size is not None:
        desc += struct.pack("<Q", size)
    return le32(0x184D2204) + desc + bytes([xxh32(desc) >> 8 & 0xFF])


def lz4_chunk(block, checksum=False, raw=False):
    out = le32(len(block) | (0x80000000 if raw else 0)) + block
    return out + le32(xxh32(block)) if checksum else out


def lz4_legacy(parts):
    out = le32(0x184C2102)
    for p in parts:
        out += lz4_chunk(lz4_block(p))
    return out


def lz4_skip(data, n=0):
    return le32(0x184D2A50 + n) + le32(len(data)) + data


@seed("lz4.valid__linked-blocks-all-checksums-skippable-legacy")
def _():
    t = tar_small() [:-1024] + tar_gnu()
    a, b, c, rest = t[:600], t[600:1200], t[1200:1300], t[1300:]
    body = a + b + c
    out = lz4_head(0x40 | 0x10 | 0x08 | 0x04, 0x40, len(body))
    out += lz4_chunk(lz4_block(a), True)
    out += lz4_chunk(lz4_block(b, a), True)
    out += lz4_chunk(c, True, raw=True)
    out += le32(0) + le32(xxh32(body))
    return out + lz4_skip(b"skip me", 5) + lz4_legacy([rest])


@seed("lz4.boundary__empty-skippable-first-then-64k-block")
def _():
    t = tar_small()
    t += bytes(65536 - len(t))
    return (lz4_skip(b"", 15) + lz4_head(0x60, 0x40) +
            lz4_chunk(lz4_block(t)) + lz4_chunk(b"\0", raw=True) + le32(0))


@seed("lz4.semantic__wrong-content-size-and-content-checksum")
def _():
    c = cpio_newc(CPIO_FILES)
    return (lz4_head(0x60 | 0x08 | 0x04, 0x50, 1) +
            lz4_chunk(lz4_block(c)) + le32(0) + le32(xxh32(c) ^ 0x5A5A5A5A))


@seed("lz4.malformed__match-offset-zero-in-second-block")
def _():
    t = tar_small()
    bad = lz4_sequence(b"x", 0, 40) + lz4_sequence(t[600:700])
    return (lz4_head(0x60 | 0x10, 0x60) +
            lz4_chunk(lz4_block(t[:600]), True) +
            lz4_chunk(bad, True) + le32(0))


@seed("lz4.truncated__legacy-inside-second-block")
def _():
    t = tar_noise(800, 17)
    return lz4_legacy([t[:700], t[700:]])[:-300]


@seed("lz4.oversized__4m-block-announced-huge-content-size")
def _():
    t = tar_huge()
    return (lz4_head(0x60 | 0x08, 0x70, (1 << 63) - 1) +
            lz4_chunk(lz4_block(t)) + le32(0x80000000 | 0x3FFFFF) + TEXT)


# --------------------------------------------------------------------------
# uuencode
# --------------------------------------------------------------------------

def uu_line(chunk, length=None):
    def ch(v):
        return 0x60 if v == 0 else v + 32

    out = bytearray([ch(len(chunk) if length is None else length)])
    padded = pad(chunk, 3)
    for i in range(0, len(padded), 3):
        v = int.from_bytes(padded[i:i + 3], "big")
        out += bytes(ch(v >> s & 63) for s in (18, 12, 6, 0))
    return bytes(out) + b"\n"


def uu_body(data, lengths=(45,)):
    out = []
    i = k = 0
    while i < len(data):
        n = lengths[k % len(lengths)]
        out.append(uu_line(data[i:i + n]))
        i += n
        k += 1
    return out


def uu(data, lengths=(45,), name=b"seed.tar", mode=b"644"):
    return (b"begin " + mode + b" " + name + b"\n" +
            b"".join(uu_body(data, lengths)) + b"`\nend\n")


@seed("uu.valid__base64-after-mail-header-with-gzip-inside")
def _():
    text = base64.b64encode(gz(tar_small(), name=b"a.tar"))
    lines = b"".join(text[i:i + 60] + b"\n" for i in range(0, len(text), 60))
    return (b"From: user@example.com\nSubject: seed\n\n"
            b"begin-base64 644 a.tar.gz\n" + lines + b"====\n")


@seed("uu.boundary__line-lengths-1-to-63")
def _():
    return uu(tar_small(), (1, 2, 3, 44, 45, 46, 62, 63), mode=b"000")


@seed("uu.semantic__line-length-larger-than-line")
def _():
    c = cpio_odc(CPIO_FILES)
    lines = uu_body(c)
    lines[3] = uu_line(c[135:150], length=45)
    return (b"begin 755 x.cpio\n" + b"".join(lines) + b"`\nend\n")


@seed("uu.malformed__illegal-characters-and-no-end-line")
def _():
    t = tar_small()
    lines = uu_body(t[:900])
    lines.insert(12, b"M~~~~{{{{\x01\x02||||\r\n")
    return (b"begin 644 one\n" + b"".join(lines) + b"`\n" +
            uu(t[900:], name=b"two"))


@seed("uu.truncated__in-the-middle-of-a-line")
def _():
    data = uu(bz2.compress(tar_noise(600, 19)), name=b"n.tar.bz2")
    return data[:len(data) // 2 + 7]


@seed("uu.oversized__tar-size-2-to-62")
def _():
    return uu(tar_huge(TEXT * 4, gnu=True), name=b"huge.tar", mode=b"777")


# --------------------------------------------------------------------------
# rpm
# --------------------------------------------------------------------------

INT32, STRING, BIN = 4, 6, 7


def rpm_lead(major=3, kind=0, name=b"seed-1.0-1"):
    return struct.pack(">4sBBHH66sHH16s", b"\xed\xab\xee\xdb", major, 0,
                       kind, 1, name, 1, 5, b"")


def rpm_header(tags, magic=b"\x8e\xad\xe8\x01", nindex=None, hsize=None,
               size_delta=0):
    index = store = b""
    for tag, kind, value in tags:
        if kind == INT32:
            store = pad(store, 4)
            raw, count = struct.pack(">I", value), 1
        elif kind == STRING:
            raw, count = value + b"\0", 1
        else:
            raw, count = value, len(value)
        index += struct.pack(">IIII", tag, kind, len(store), count)
        store += raw
    n = len(tags) if nindex is None else nindex
    size = len(store) + size_delta if hsize is None else hsize
    return magic + bytes(4) + struct.pack(">II", n, size) + index + store


def rpm_main_tags(compressor):
    return [(1000, STRING, b"seed"), (1001, STRING, b"1.0"),
            (1002, STRING, b"1"), (1009, INT32, 168),
            (1021, STRING, b"linux"), (1022, STRING, b"noarch"),
            (1124, STRING, b"cpio"), (1126, STRING, b"9"),
            (1125, STRING, compressor)]


def rpm_signature(rest):
    return pad(rpm_header([
        (1000, INT32, len(rest)),
        (1004, BIN, hashlib.md5(rest).digest())]), 8)


@seed("rpm.valid__signature-and-header-xz-newc-crc")
def _():
    payload = lzma.compress(cpio_newc(CPIO_FILES, crc=True),
                            lzma.FORMAT_XZ, lzma.CHECK_CRC32)
    rest = rpm_header(rpm_main_tags(b"xz")) + payload
    return rpm_lead() + rpm_signature(rest) + rest


@seed("rpm.boundary__source-v4-zero-entry-header-bzip2")
def _():
    return (rpm_lead(major=4, kind=1, name=b"n" * 66) + rpm_header([]) +
            rpm_header([(1000, STRING, b"")]) +
            bz2.compress(cpio_newc([("empty", b""), ("one", b"1")])))


@seed("rpm.semantic__header-store-size-too-small-gzip")
def _():
    rest = rpm_header(rpm_main_tags(b"gzip"), size_delta=-5)
    rest += gz(cpio_newc(CPIO_FILES))
    return rpm_lead() + rpm_signature(rest) + rest


@seed("rpm.malformed__wrong-signature-header-magic")
def _():
    rest = rpm_header(rpm_main_tags(b"lzma"))
    rest += lzma_alone(cpio_newc(CPIO_FILES))
    sig = pad(rpm_header([(1000, INT32, len(rest))],
                         magic=b"\x8e\xad\xe9\x01"), 8)
    return rpm_lead() + sig + rest


@seed("rpm.truncated__inside-main-header-index")
def _():
    rest = rpm_header(rpm_main_tags(b"gzip")) + gz(cpio_odc(CPIO_FILES))
    front = rpm_lead() + rpm_signature(rest)
    return front + rest[:16 + 16 * 4 + 6]


@seed("rpm.oversized__index-count-overflows-32-bits")
def _():
    rest = rpm_header(rpm_main_tags(b"gzip"), nindex=0x10000001,
                      hsize=0xFFFFFFF0)
    rest += gz(cpio_newc(CPIO_FILES))
    return rpm_lead() + rpm_signature(rest) + rest


# --------------------------------------------------------------------------

NAME_RE = re.compile(
    r"(gzip|bzip2|compress|xz|lzma|lzip|lz4|uu|rpm)\."
    r"(valid|boundary|semantic|malformed|truncated|oversized)__[a-z0-9-]+")


def main():
    if len(sys.argv) != 2:
        print("usage: generate.py OUTPUT_DIR", file=sys.stderr)
        return 2
    written = 0
    for name, build in SEEDS:
        try:
            if not NAME_RE.fullmatch(name):
                raise ValueError("bad seed name")
            data = build()
            if not 0 < len(data) < 65536:
                raise ValueError("bad seed size %d" % len(data))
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