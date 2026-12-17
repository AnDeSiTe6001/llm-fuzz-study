```python
#!/usr/bin/env python3
"""Generate libarchive filter seeds. Usage: gen.py <existing-empty-directory>"""
import base64
import bz2
import hashlib
import lzma
import os
import struct
import sys
import zlib

SEEDS = []


def seed(fmt, partition, desc):
    def register(fn):
        SEEDS.append((f"{fmt}.{partition}__{desc}", fn))
        return fn
    return register


# --------------------------------------------------------------------------
# Payloads
# --------------------------------------------------------------------------

def text(n, tag="line"):
    out = bytearray()
    i = 0
    while len(out) < n:
        digest = hashlib.sha256(f"{tag}{i}".encode()).hexdigest()[:16]
        out += f"{tag} {i:04d} {digest}\n".encode()
        i += 1
    return bytes(out[:n])


def tar_entry(name, data=b"", typeflag=b"0", size=None, link=b""):
    size = len(data) if size is None else size
    h = bytearray(512)

    def put(off, value):
        h[off:off + len(value)] = value

    put(0, name)
    put(100, b"0000644\0")
    put(108, b"0001750\0")
    put(116, b"0001750\0")
    put(124, b"%011o\0" % size)
    put(136, b"%011o\0" % 1700000000)
    put(148, b" " * 8)
    put(156, typeflag)
    put(157, link)
    put(257, b"ustar\x0000")
    put(265, b"user")
    put(297, b"user")
    put(329, b"0000000\0")
    put(337, b"0000000\0")
    put(148, b"%06o\0 " % sum(h))
    return bytes(h) + data + bytes(-len(data) % 512)


def tar(*entries):
    return b"".join(entries) + bytes(1024)


def small_tar(n=600):
    return tar(
        tar_entry(b"dir/", typeflag=b"5"),
        tar_entry(b"dir/a.txt", text(n)),
        tar_entry(b"dir/link", typeflag=b"2", link=b"a.txt"),
    )


def huge_tar(fill):
    """An entry that claims 8 GiB - 1 but only has `fill` zero bytes."""
    return tar_entry(b"huge.bin", size=0o77777777777) + bytes(fill)


def cpio_entry(name, data=b"", mode=0o100644, ino=1, size=None, crc=False):
    size = len(data) if size is None else size
    fields = [ino, mode, 1, 1000, 1000, 1700000000, size, 8, 1, 0, 0,
              len(name) + 1, sum(data) & 0xFFFFFFFF if crc else 0]
    out = b"070702" if crc else b"070701"
    out += b"".join(b"%08X" % f for f in fields) + name + b"\0"
    out += bytes(-len(out) % 4)
    return out + data + bytes(-len(data) % 4)


def small_cpio(n=300, crc=False):
    return (cpio_entry(b"./usr", mode=0o040755, ino=1, crc=crc)
            + cpio_entry(b"./usr/file", text(n, "cpio"), ino=2, crc=crc)
            + cpio_entry(b"./usr/link", b"file", mode=0o120777, ino=3, crc=crc)
            + cpio_entry(b"TRAILER!!!", mode=0, ino=0, crc=crc))


# --------------------------------------------------------------------------
# gzip
# --------------------------------------------------------------------------

def deflate(data):
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


def stored(data, final=False, length=None):
    n = len(data) if length is None else length
    return bytes([1 if final else 0]) + struct.pack("<HH", n, n ^ 0xFFFF) + data


def gz(data, extra=None, name=None, comment=None, hcrc=False, ftext=False,
       body=None, crc=None, isize=None, hcrc_xor=0):
    flags = ((1 if ftext else 0) | (2 if hcrc else 0)
             | (4 if extra is not None else 0)
             | (8 if name is not None else 0)
             | (16 if comment is not None else 0))
    h = b"\x1f\x8b\x08" + bytes([flags]) + struct.pack("<I", 1700000000) + b"\x02\x03"
    if extra is not None:
        h += struct.pack("<H", len(extra)) + extra
    if name is not None:
        h += name + b"\0"
    if comment is not None:
        h += comment + b"\0"
    if hcrc:
        h += struct.pack("<H", (zlib.crc32(h) & 0xFFFF) ^ hcrc_xor)
    body = deflate(data) if body is None else body
    crc = zlib.crc32(data) if crc is None else crc
    isize = len(data) if isize is None else isize
    return h + body + struct.pack("<II", crc, isize & 0xFFFFFFFF)


@seed("gzip", "valid", "all-optional-fields-two-members")
def _():
    t = small_tar()
    extra = b"AP" + struct.pack("<H", 4) + b"\x01\x02\x03\x04"
    return (gz(t[:700], extra=extra, name=b"seed.tar", comment=b"first member",
               hcrc=True, ftext=True)
            + gz(t[700:], name=b"part2"))


@seed("gzip", "boundary", "empty-fields-stored-blocks-0-and-1")
def _():
    t = tar(tar_entry(b"a", b"x"))
    body = stored(b"") + stored(t[:1]) + stored(t[1:]) + stored(b"", True)
    return gz(b"", extra=b"", name=b"", comment=b"", hcrc=True) + gz(t, body=body)


@seed("gzip", "semantic", "wrong-header-crc-data-crc-isize")
def _():
    c = small_cpio()
    return gz(c, name=b"seed.cpio", hcrc=True, hcrc_xor=0x5555,
              crc=zlib.crc32(c) ^ 0xDEADBEEF, isize=len(c) - 7)


@seed("gzip", "malformed", "reserved-block-type-after-stored")
def _():
    t = small_tar(200)
    # Non-final stored block, then a final block of the illegal type 3.
    return gz(t, comment=b"bad block", body=stored(t[:1100]) + b"\x07\x00\x00\x00")


@seed("gzip", "truncated", "inside-dynamic-huffman-data")
def _():
    g = gz(small_tar(2500), extra=b"XX\x00\x00")
    return g[:len(g) * 3 // 5]


@seed("gzip", "oversized", "stored-len-65535-and-8gib-entry")
def _():
    part = huge_tar(64)
    return gz(part, body=stored(part, True, length=0xFFFF), isize=0xFFFFFFFF)


# --------------------------------------------------------------------------
# bzip2
# --------------------------------------------------------------------------

def get_bits(data, pos, width):
    n = int.from_bytes(data, "big")
    return (n >> (len(data) * 8 - pos - width)) & ((1 << width) - 1)


def set_bits(data, pos, width, value):
    n = int.from_bytes(data, "big")
    shift = len(data) * 8 - pos - width
    n &= ~(((1 << width) - 1) << shift)
    n |= value << shift
    return n.to_bytes(len(data), "big")


@seed("bzip2", "valid", "two-streams-level-1-and-9")
def _():
    t = small_tar()
    return bz2.compress(t[:900], 1) + bz2.compress(t[900:], 9)


@seed("bzip2", "boundary", "empty-stream-then-rle-run-limits")
def _():
    runs = (1, 3, 4, 5, 254, 255, 256, 258, 259, 260, 518)
    data = b"".join(bytes([65 + i]) * n for i, n in enumerate(runs))
    return bz2.compress(b"", 1) + bz2.compress(data, 1) + bz2.compress(b"z", 9)


@seed("bzip2", "semantic", "wrong-combined-crc")
def _():
    z = bz2.compress(small_cpio(), 5)
    bits = f"{int.from_bytes(z, 'big'):0{len(z) * 8}b}"
    pos = bits.rindex(f"{0x177245385090:048b}") + 48
    return set_bits(z, pos, 32, get_bits(z, pos, 32) ^ 0xA5A5A5A5)


@seed("bzip2", "malformed", "origptr-out-of-range-in-second-stream")
def _():
    t = small_tar()
    bad = bz2.compress(t[1200:], 9)
    # "BZh9", block magic, block CRC and the randomised bit come before origPtr.
    bad = set_bits(bad, 32 + 48 + 32 + 1, 24, 0xFFFFFF)
    return bz2.compress(t[:1200], 9) + bad


@seed("bzip2", "truncated", "inside-huffman-data")
def _():
    z = bz2.compress(small_tar(2500), 9)
    return z[:len(z) * 2 // 3]


@seed("bzip2", "oversized", "8gib-entry-highly-compressed-zeros")
def _():
    return bz2.compress(huge_tar(1 << 20), 9)


# --------------------------------------------------------------------------
# compress (.Z); code widths follow the libarchive decoder
# --------------------------------------------------------------------------

class LzwWriter:
    def __init__(self, maxbits, block):
        self.out = bytearray([0x1F, 0x9D, maxbits | (0x80 if block else 0)])
        self.maxbits = maxbits
        self.maxcode = 1 << maxbits
        self.first_free = 257 if block else 256
        self.acc = 0
        self.nacc = 0
        self.pads = []
        self.restart()

    def restart(self):
        self.bits = 9
        self.section_end = 511
        self.section = 0
        self.free = self.first_free
        self.have_old = False

    def put(self, code):
        self.acc |= code << self.nacc
        self.nacc += self.bits
        while self.nacc >= 8:
            self.out.append(self.acc & 0xFF)
            self.acc >>= 8
            self.nacc -= 8
            self.section += 1

    def flush(self):
        if self.nacc:
            self.out.append(self.acc & 0xFF)
            self.section += 1
        self.acc = 0
        self.nacc = 0

    def emit(self, code):
        self.put(code)
        if self.have_old and self.free < self.maxcode:
            self.free += 1
        self.have_old = True
        if self.free > self.section_end:
            self.bits += 1
            self.section = 0
            self.section_end = (self.maxcode if self.bits == self.maxbits
                                else (1 << self.bits) - 1)

    def reset(self):
        self.put(256)
        self.flush()
        start = len(self.out)
        while self.section % self.bits:
            self.out.append(0)
            self.section += 1
        self.pads.append((start, len(self.out)))
        self.restart()


def lzw(data, maxbits=16, block=True, reset_at=()):
    w = LzwWriter(maxbits, block)
    table = {}
    nxt = w.first_free
    cur = None
    for i, c in enumerate(data):
        if i in reset_at and cur is not None:
            w.emit(cur)
            w.reset()
            table = {}
            nxt = w.first_free
            cur = None
        if cur is None:
            cur = c
            continue
        key = (cur, c)
        if key in table:
            cur = table[key]
            continue
        w.emit(cur)
        if nxt < w.maxcode:
            table[key] = nxt
            nxt += 1
        cur = c
    if cur is not None:
        w.emit(cur)
    w.flush()
    return bytes(w.out), w.pads


@seed("compress", "valid", "16-bit-block-mode-with-reset")
def _():
    t = small_tar(2000)
    return lzw(t, 16, True, reset_at=(2100,))[0]


@seed("compress", "boundary", "maxbits-9-full-table")
def _():
    return lzw(b"A" * 300 + text(1500), 9, True)[0]


@seed("compress", "semantic", "reset-code-without-block-mode-flag")
def _():
    z = bytearray(lzw(small_cpio(900), 12, True, reset_at=(800,))[0])
    z[2] &= 0x7F
    return bytes(z)


@seed("compress", "malformed", "code-beyond-free-entry")
def _():
    w = LzwWriter(14, True)
    # 257 right after one literal is the KwKwK case; 450 is not defined yet.
    for code in [65, 257, 258, 66, 67, 259, 450, 65, 66]:
        w.emit(code)
    w.flush()
    return bytes(w.out)


@seed("compress", "truncated", "inside-padding-after-reset")
def _():
    z, pads = lzw(small_tar(1800), 13, True, reset_at=(1901,))
    start, end = pads[0]
    return z[:start + (end - start) // 2]


@seed("compress", "oversized", "long-kwkwk-chains-8gib-entry")
def _():
    return lzw(huge_tar(600000), 16, True)[0]


# --------------------------------------------------------------------------
# xz
# --------------------------------------------------------------------------

LZMA2_PROP_64K = b"\x08"
FOOTER_MAGIC = b"YZ"


def vli(n):
    out = bytearray()
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def xz_block_header(filters, csize=None, usize=None):
    flags = len(filters) - 1
    body = b""
    if csize is not None:
        flags |= 0x40
        body += vli(csize)
    if usize is not None:
        flags |= 0x80
        body += vli(usize)
    for fid, props in filters:
        body += vli(fid) + vli(len(props)) + props
    body = bytes([flags]) + body
    body += bytes(-(len(body) + 1) % 4)
    h = bytes([(len(body) + 1 + 4) // 4 - 1]) + body
    return h + struct.pack("<I", zlib.crc32(h))


def xz_check(data, check):
    if check == 0:
        return b""
    if check == 1:
        return struct.pack("<I", zlib.crc32(data))
    if check == 10:
        return hashlib.sha256(data).digest()
    raise ValueError(check)


def xz_block(data, check, chain=(), header=None, sizes=False):
    """Return (block bytes, unpadded size, uncompressed size).

    `chain` lists (python filter dict, filter id, properties) before LZMA2.
    """
    raw = lzma.compress(data, lzma.FORMAT_RAW, filters=[c[0] for c in chain]
                        + [{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 16}])
    if header is None:
        filters = [(c[1], c[2]) for c in chain] + [(0x21, LZMA2_PROP_64K)]
        header = xz_block_header(filters, len(raw) if sizes else None,
                                 len(data) if sizes else None)
    chk = xz_check(data, check)
    block = header + raw + bytes(-len(raw) % 4) + chk
    return block, len(header) + len(raw) + len(chk), len(data)


def xz_index(records):
    b = b"\0" + vli(len(records))
    for unpadded, usize in records:
        b += vli(unpadded) + vli(usize)
    b += bytes(-len(b) % 4)
    return b + struct.pack("<I", zlib.crc32(b))


def xz_stream(blocks, check, records=None):
    flags = bytes([0, check])
    head = b"\xfd7zXZ\0" + flags + struct.pack("<I", zlib.crc32(flags))
    if records is None:
        records = [(b[1], b[2]) for b in blocks]
    index = xz_index(records)
    tail = struct.pack("<I", len(index) // 4 - 1) + flags
    return (head + b"".join(b[0] for b in blocks) + index
            + struct.pack("<I", zlib.crc32(tail)) + tail + FOOTER_MAGIC)


X86 = ({"id": lzma.FILTER_X86}, 4, b"")
ARM = ({"id": lzma.FILTER_ARM}, 7, b"")
DELTA4 = ({"id": lzma.FILTER_DELTA, "dist": 4}, 3, b"\x03")


@seed("xz", "valid", "bcj-delta-multiblock-sha256-padded-streams")
def _():
    t = small_tar()
    first = xz_stream([xz_block(t[:600], 10, (X86,), sizes=True),
                       xz_block(t[600:1200], 10, (DELTA4,))], 10)
    second = xz_stream([xz_block(t[1200:], 1, (ARM, DELTA4))], 1)
    return first + bytes(8) + second


@seed("xz", "boundary", "no-blocks-empty-block-one-byte-no-check")
def _():
    return (xz_stream([], 0)
            + xz_stream([xz_block(b"", 0), xz_block(b"A", 0, sizes=True)], 0))


@seed("xz", "semantic", "index-size-contradicts-block")
def _():
    b = xz_block(small_cpio(), 1)
    return xz_stream([b], 1, records=[(b[1], b[2] + 1)])


@seed("xz", "malformed", "lzma2-not-last-in-filter-chain")
def _():
    t = small_tar()
    good = xz_block(t[:1024], 1)
    header = xz_block_header([(0x21, LZMA2_PROP_64K), (3, b"\x00")])
    return xz_stream([good, xz_block(t[1024:], 1, header=header)], 1)


@seed("xz", "truncated", "inside-index")
def _():
    blocks = [xz_block(small_tar(), 10), xz_block(b"tail" * 8, 10)]
    end_of_blocks = 12 + sum(len(b[0]) for b in blocks)
    return xz_stream(blocks, 10)[:end_of_blocks + 3]


@seed("xz", "oversized", "block-header-announces-terabytes")
def _():
    header = xz_block_header([(0x21, b"\x16")], csize=1 << 40, usize=1 << 50)
    return xz_stream([xz_block(huge_tar(2048), 1, header=header)], 1)


# --------------------------------------------------------------------------
# lzma (legacy .lzma)
# --------------------------------------------------------------------------

def lzma_alone(data, dict_size=1 << 16, lc=3, lp=0, pb=2,
               header_dict=None, size=None):
    z = bytearray(lzma.compress(data, lzma.FORMAT_ALONE, filters=[
        {"id": lzma.FILTER_LZMA1, "dict_size": dict_size,
         "lc": lc, "lp": lp, "pb": pb}]))
    if header_dict is not None:
        z[1:5] = struct.pack("<I", header_dict)
    if size is not None:
        z[5:13] = struct.pack("<Q", size)
    return bytes(z)


@seed("lzma", "valid", "lc0-lp2-pb0-end-marker")
def _():
    return lzma_alone(small_tar(), lc=0, lp=2, pb=0)


@seed("lzma", "boundary", "min-dict-match-at-full-distance-known-size")
def _():
    noise = b"".join(hashlib.sha256(bytes([i])).digest() for i in range(16))
    data = (noise + bytes(4096 - len(noise))) * 2 + noise[:33]
    return lzma_alone(data, dict_size=4096, lc=4, size=len(data))


@seed("lzma", "semantic", "size-field-smaller-than-data")
def _():
    c = small_cpio(900)
    return lzma_alone(c, dict_size=1 << 20, size=len(c) // 2)


@seed("lzma", "malformed", "corrupt-range-coder-midstream")
def _():
    z = bytearray(lzma_alone(small_tar(1500), dict_size=1 << 15, pb=0))
    mid = 13 + (len(z) - 13) // 2
    z[mid:] = b"\xff" * (len(z) - mid)
    return bytes(z)


@seed("lzma", "truncated", "odd-dict-size-cut-in-data")
def _():
    z = lzma_alone(small_tar(1500), header_dict=0x03E00000)
    return z[:len(z) * 2 // 3]


@seed("lzma", "oversized", "size-field-256gib")
def _():
    return lzma_alone(huge_tar(4096), header_dict=1 << 25, size=(1 << 38) - 1)


# --------------------------------------------------------------------------
# lzip
# --------------------------------------------------------------------------

def lzip(data, version=1, dict_byte=16, crc=None, usize=None, msize=None, raw=None):
    if raw is None:
        raw = lzma.compress(data, lzma.FORMAT_RAW, filters=[
            {"id": lzma.FILTER_LZMA1, "dict_size": 4096,
             "lc": 3, "lp": 0, "pb": 2}])
    out = b"LZIP" + bytes([version, dict_byte]) + raw
    out += struct.pack("<IQ", zlib.crc32(data) if crc is None else crc,
                       len(data) if usize is None else usize)
    if version >= 1:
        out += struct.pack("<Q", len(out) + 8 if msize is None else msize)
    return out


@seed("lzip", "valid", "v1-two-members-fractional-dict")
def _():
    t = small_tar()
    return lzip(t[:800], dict_byte=16 | (3 << 5)) + lzip(t[800:], dict_byte=20)


@seed("lzip", "boundary", "v0-min-dict-empty-and-one-byte-members")
def _():
    return (lzip(b"A", version=0, dict_byte=12)
            + lzip(b"", version=0, dict_byte=12)
            + lzip(b"B", version=0, dict_byte=13 | (7 << 5)))


@seed("lzip", "semantic", "member-size-and-data-size-mismatch")
def _():
    c = small_cpio()
    return lzip(c, usize=len(c) + 1, msize=77)


@seed("lzip", "malformed", "second-member-bad-first-lzma-byte")
def _():
    t = small_tar()
    bad = bytearray(lzip(t[1024:]))
    bad[6] = 0xFF
    return lzip(t[:1024]) + bytes(bad)


@seed("lzip", "truncated", "inside-v1-trailer")
def _():
    return lzip(small_tar())[:-11]


@seed("lzip", "oversized", "128mib-dict-huge-trailer-sizes")
def _():
    return lzip(huge_tar(3000), dict_byte=27, usize=1 << 60, msize=(1 << 63) - 1)


# --------------------------------------------------------------------------
# lz4
# --------------------------------------------------------------------------

M32 = 0xFFFFFFFF
P1, P2, P3, P4, P5 = 2654435761, 2246822519, 3266489917, 668265263, 374761393


def rotl(x, r):
    x &= M32
    return ((x << r) | (x >> (32 - r))) & M32


def xxh32(data, start=0):
    n = len(data)
    i = 0
    if n >= 16:
        v = [(start + P1 + P2) & M32, (start + P2) & M32, start, (start - P1) & M32]
        while i + 16 <= n:
            for k, x in enumerate(struct.unpack_from("<4I", data, i)):
                v[k] = (rotl(v[k] + x * P2, 13) * P1) & M32
            i += 16
        h = rotl(v[0], 1) + rotl(v[1], 7) + rotl(v[2], 12) + rotl(v[3], 18)
    else:
        h = start + P5
    h = (h + n) & M32
    while i + 4 <= n:
        x = struct.unpack_from("<I", data, i)[0]
        h = (rotl(h + x * P3, 17) * P4) & M32
        i += 4
    while i < n:
        h = (rotl(h + data[i] * P5, 11) * P1) & M32
        i += 1
    h ^= h >> 15
    h = (h * P2) & M32
    h ^= h >> 13
    h = (h * P3) & M32
    return h ^ (h >> 16)


def lz4_length(n):
    out = bytearray()
    while n >= 255:
        out.append(255)
        n -= 255
    out.append(n)
    return bytes(out)


def lz4_sequence(literals, offset=None, match=0):
    ll = len(literals)
    ml = match - 4 if offset is not None else 0
    out = bytes([(min(ll, 15) << 4) | min(ml, 15)])
    if ll >= 15:
        out += lz4_length(ll - 15)
    out += literals
    if offset is not None:
        out += struct.pack("<H", offset)
        if ml >= 15:
            out += lz4_length(ml - 15)
    return out


def lz4_block(data, prefix=b""):
    buf = prefix + data
    end = len(buf)
    i = anchor = len(prefix)
    table = {buf[p:p + 4]: p for p in range(len(prefix))}
    out = bytearray()
    while i < end - 12:
        key = buf[i:i + 4]
        p = table.get(key)
        table[key] = i
        if p is None or i - p > 65535:
            i += 1
            continue
        m = 4
        while i + m < end - 5 and buf[p + m] == buf[i + m]:
            m += 1
        out += lz4_sequence(buf[anchor:i], i - p, m)
        i += m
        anchor = i
    out += lz4_sequence(buf[anchor:])
    return bytes(out)


def lz4_frame(blocks, content, bd=4, independent=True, block_sum=False,
              size=None, content_sum=None, end=True):
    """`blocks` holds (payload, is_uncompressed) pairs."""
    flag = (0x40 | (0x20 if independent else 0) | (0x10 if block_sum else 0)
            | (0x08 if size is not None else 0)
            | (0x04 if content_sum is not None else 0))
    desc = bytes([flag, bd << 4])
    if size is not None:
        desc += struct.pack("<Q", size)
    out = struct.pack("<I", 0x184D2204) + desc
    out += bytes([(xxh32(desc) >> 8) & 0xFF])
    for payload, plain in blocks:
        out += struct.pack("<I", len(payload) | (0x80000000 if plain else 0))
        out += payload
        if block_sum:
            out += struct.pack("<I", xxh32(payload))
    if end:
        out += bytes(4)
        if content_sum is not None:
            out += struct.pack("<I", xxh32(content) ^ content_sum)
    return out


def lz4_skippable(data, nibble=0, length=None):
    return struct.pack("<II", 0x184D2A50 + nibble,
                       len(data) if length is None else length) + data


def lz4_legacy(chunks):
    out = struct.pack("<I", 0x184C2102)
    for c in chunks:
        z = lz4_block(c)
        out += struct.pack("<I", len(z)) + z
    return out


@seed("lz4", "valid", "linked-blocks-checksums-skippable-legacy")
def _():
    t = small_tar(1200)
    a, b, c, rest = t[:700], t[700:1400], t[1400:1500], t[1500:]
    content = a + b + c
    frame = lz4_frame([(lz4_block(a), False), (lz4_block(b, a), False), (c, True)],
                      content, bd=5, independent=False, block_sum=True,
                      size=len(content), content_sum=0)
    return frame + lz4_skippable(b"user data", 3) + lz4_legacy([rest])


@seed("lz4", "boundary", "full-64k-block-one-byte-block-empty-frame")
def _():
    t = small_tar()
    full = t + bytes(65536 - len(t))
    return (lz4_frame([(lz4_block(full), False), (b"\0", True)], full + b"\0",
                      size=65537, content_sum=0)
            + lz4_skippable(b"", 15)
            + lz4_frame([], b"", size=0, content_sum=0))


@seed("lz4", "semantic", "wrong-content-size-and-content-checksum")
def _():
    c = small_cpio()
    return lz4_frame([(lz4_block(c), False)], c, bd=6, size=len(c) * 3,
                     content_sum=0x01020304)


@seed("lz4", "malformed", "match-offset-zero-with-good-block-checksum")
def _():
    t = small_tar()
    bad = b"\x40ABCD\x00\x00" + b"\x50HELLO"
    return lz4_frame([(lz4_block(t[:1100]), False), (bad, False)], t, block_sum=True)


@seed("lz4", "truncated", "legacy-second-block-cut")
def _():
    t = small_tar(1500)
    z = lz4_legacy([t[:1024], t[1024:]])
    first = len(lz4_legacy([t[:1024]]))
    return z[:first + 4 + (len(z) - first - 4) // 2]


@seed("lz4", "oversized", "4mib-block-size-without-data")
def _():
    part = huge_tar(1024)
    frame = lz4_frame([(lz4_block(part), False)], part, bd=7,
                      size=(1 << 63) - 1, end=False)
    return frame + struct.pack("<I", 0x80000000 | (4 << 20)) + b"only a few bytes"


# --------------------------------------------------------------------------
# uuencode / base64
# --------------------------------------------------------------------------

def uu_char(v):
    return 0x60 if v == 0 else 0x20 + v


def uu_line(data, checksum=False, eol=b"\n"):
    out = bytearray([uu_char(len(data))])
    for i in range(0, len(data), 3):
        a, b, c = data[i:i + 3].ljust(3, b"\0")
        out += bytes(uu_char(v) for v in (
            a >> 2, ((a & 3) << 4) | (b >> 4), ((b & 15) << 2) | (c >> 6), c & 63))
    if checksum:
        out.append(uu_char(sum(data) & 63))
    return bytes(out) + eol


def uu(data, name=b"seed", checksum=False):
    out = b"begin 644 " + name + b"\n"
    for i in range(0, len(data), 45):
        out += uu_line(data[i:i + 45], checksum)
    return out + b"`\nend\n"


def b64_lines(data, eol=b"\n"):
    return [base64.b64encode(data[i:i + 45]) + eol for i in range(0, len(data), 45)]


def b64(data, name=b"seed", eol=b"\n"):
    return (b"begin-base64 644 " + name + eol + b"".join(b64_lines(data, eol))
            + b"====" + eol)


@seed("uu", "valid", "mail-text-line-checksums-then-base64-gzip-tar")
def _():
    g = gz(small_tar(), name=b"seed.tar")
    half = len(g) // 2
    return (b"Subject: two parts\n\nThe archive follows.\n\n"
            + uu(g[:half], b"seed.tgz", checksum=True)
            + b"\nsecond part\n" + b64(g[half:], b"seed.tgz"))


@seed("uu", "boundary", "line-lengths-1-44-45-63-space-terminator")
def _():
    d = text(400)
    out = b"begin 000 a\n"
    pos = 0
    for n in (45, 1, 2, 3, 44, 45, 46, 62, 63):
        out += uu_line(d[pos:pos + n])
        pos += n
    return out + b" \nend\n"


@seed("uu", "semantic", "length-char-larger-than-line")
def _():
    c = small_cpio()
    lines = [uu_line(c[i:i + 45]) for i in range(0, len(c), 45)]
    lines[3] = lines[3][:21] + b"\n"
    return b"begin 755 seed.cpio\n" + b"".join(lines) + b"`\nend\n"


@seed("uu", "malformed", "base64-illegal-characters-midstream")
def _():
    lines = b64_lines(small_tar(200))
    lines[4] = lines[4][:10] + b"*\x01=~" + lines[4][14:]
    return b"begin-base64 644 seed.tar\n" + b"".join(lines) + b"====\n"


@seed("uu", "truncated", "crlf-base64-compress-cut-in-line")
def _():
    s = b64(lzw(small_tar(900))[0], b"seed.tar.Z", eol=b"\r\n")
    cut = len(s) * 2 // 3
    if s[cut - 1:cut] in (b"\r", b"\n"):
        cut += 5
    return s[:cut]


@seed("uu", "oversized", "cpio-entry-announces-4gib")
def _():
    return uu(cpio_entry(b"small", b"ok")
              + cpio_entry(b"huge", text(100), ino=2, size=0xFFFFFFFF), b"huge.cpio")


# --------------------------------------------------------------------------
# rpm
# --------------------------------------------------------------------------

INT32, STRING, BIN, STRING_ARRAY = 4, 6, 7, 8


def rpm_lead(major=3, kind=0, name=b"seed-1.0-1"):
    return (b"\xed\xab\xee\xdb" + bytes([major, 0]) + struct.pack(">HH", kind, 1)
            + name.ljust(66, b"\0") + struct.pack(">HH", 1, 5) + bytes(16))


def rpm_header(tags, region=None, nindex=None, nbytes=None,
               magic=b"\x8e\xad\xe8\x01"):
    entries = []
    store = bytearray()
    for tag, typ, value in tags:
        if typ == INT32:
            store += bytes(-len(store) % 4)
            raw, count = struct.pack(f">{len(value)}I", *value), len(value)
        elif typ == STRING:
            raw, count = value + b"\0", 1
        elif typ == STRING_ARRAY:
            raw, count = b"".join(v + b"\0" for v in value), len(value)
        else:
            raw, count = value, len(value)
        entries.append(struct.pack(">IIII", tag, typ, len(store), count))
        store += raw
    if region is not None:
        total = len(entries) + 1
        entries.insert(0, struct.pack(">IIII", region, BIN, len(store), 16))
        store += struct.pack(">IIiI", region, BIN, -16 * total, 16)
    return (magic + bytes(4)
            + struct.pack(">II", len(entries) if nindex is None else nindex,
                          len(store) if nbytes is None else nbytes)
            + b"".join(entries) + bytes(store))


def rpm_main_tags(compressor):
    return [
        (1000, STRING, b"seed"),
        (1001, STRING, b"1.0"),
        (1002, STRING, b"1"),
        (1009, INT32, [304]),
        (1021, STRING, b"linux"),
        (1022, STRING, b"x86_64"),
        (1117, STRING_ARRAY, [b"file", b"link"]),
        (1124, STRING, b"cpio"),
        (1125, STRING, compressor),
        (1126, STRING, b"9"),
    ]


def rpm_signature(header, payload, size=None, md5=None):
    signed = header + payload
    sig = rpm_header([
        (269, STRING, hashlib.sha1(header).hexdigest().encode()),
        (1000, INT32, [len(signed) if size is None else size]),
        (1004, BIN, hashlib.md5(signed).digest() if md5 is None else md5),
        (1007, INT32, [len(payload)]),
    ], region=62)
    return sig + bytes(-len(sig) % 8)


@seed("rpm", "valid", "binary-v3-signed-regions-gzip-cpio")
def _():
    payload = gz(small_cpio())
    header = rpm_header(rpm_main_tags(b"gzip"), region=63)
    return rpm_lead() + rpm_signature(header, payload) + header + payload


@seed("rpm", "boundary", "source-v4-empty-signature-one-tag-plain-cpio")
def _():
    return (rpm_lead(major=4, kind=1) + rpm_header([])
            + rpm_header([(1000, STRING, b"")]) + small_cpio(crc=True))


@seed("rpm", "semantic", "short-store-size-wrong-digest-xz-labelled-gzip")
def _():
    payload = xz_stream([xz_block(small_cpio(), 1)], 1)
    # The store ends in 8 zero bytes that the size field leaves out, so the
    # reader meets them as padding between the header and the payload.
    tags = rpm_main_tags(b"gzip") + [(1146, BIN, b"\x11" * 8 + bytes(8))]
    full = rpm_header(tags)
    true_size = struct.unpack_from(">I", full, 12)[0]
    header = rpm_header(tags, nbytes=true_size - 8)
    return (rpm_lead() + rpm_signature(header, payload, size=1, md5=b"\xee" * 16)
            + header + payload)


@seed("rpm", "malformed", "bad-signature-header-magic")
def _():
    payload = bz2.compress(small_cpio())
    header = rpm_header(rpm_main_tags(b"bzip2"))
    sig = bytearray(rpm_signature(header, payload))
    sig[2] = 0xE9
    return rpm_lead() + bytes(sig) + header + payload


@seed("rpm", "truncated", "inside-main-header-store")
def _():
    header = rpm_header(rpm_main_tags(b"lzma"), region=63)
    payload = lzma_alone(small_cpio())
    front = rpm_lead() + rpm_signature(header, payload)
    return front + header[:len(header) - 40]


@seed("rpm", "oversized", "index-count-overflows-32-bit-size")
def _():
    payload = gz(small_cpio())
    good = rpm_header(rpm_main_tags(b"gzip"))
    header = rpm_header(rpm_main_tags(b"gzip"), nindex=0x10000001, nbytes=0xFFFFFFF0)
    return rpm_lead() + rpm_signature(good, payload) + header + payload


# --------------------------------------------------------------------------

def main():
    if len(sys.argv) != 2:
        print("usage: gen.py <output-directory>", file=sys.stderr)
        return 2
    failed = 0
    for name, build in SEEDS:
        try:
            data = build()
            if len(data) >= 65536:
                raise ValueError(f"seed too large: {len(data)} bytes")
            with open(os.path.join(sys.argv[1], name), "wb") as f:
                f.write(data)
        except Exception as exc:
            failed += 1
            print(f"{name}: {type(exc).__name__}: {exc}", file=sys.stderr)
    print(f"wrote {len(SEEDS) - failed} of {len(SEEDS)} seeds")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```