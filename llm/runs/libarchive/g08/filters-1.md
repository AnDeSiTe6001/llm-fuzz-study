```python
import binascii
import base64
import bz2
import hashlib
import lzma
import os
import random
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


# ---------------------------------------------------------------- payloads

TEXT = b"".join(b"line %d: the quick brown fox\n" % i for i in range(24))
NOISE = random.Random(7).randbytes(900)


def tar(*members, fmt=tarfile.USTAR_FORMAT):
    """Members are (name, data) or (name, data, announced size)."""
    out = b""
    for member in members:
        name, data = member[0], member[1]
        ti = tarfile.TarInfo(name)
        ti.size = member[2] if len(member) > 2 else len(data)
        ti.mtime = 1000000000
        ti.uname = ti.gname = "user"
        out += ti.tobuf(fmt, "utf-8", "surrogateescape")
        out += data + bytes(-len(data) % 512)
    return out + bytes(1024)


def cpio_newc(*members):
    out = b""
    items = list(members) + [("TRAILER!!!", b"")]
    for ino, (name, data) in enumerate(items, 1):
        nm = name.encode() + b"\0"
        mode = 0 if name == "TRAILER!!!" else 0o100644
        fields = (ino, mode, 1, 0, 0, 1000000000, len(data),
                  0, 0, 0, 0, len(nm), 0)
        out += b"070701" + b"".join(b"%08x" % f for f in fields) + nm
        out += bytes(-len(out) % 4)
        out += data
        out += bytes(-len(out) % 4)
    return out


def cpio_odc(*members):
    out = b""
    items = list(members) + [("TRAILER!!!", b"")]
    for ino, (name, data) in enumerate(items, 1):
        nm = name.encode() + b"\0"
        mode = 0 if name == "TRAILER!!!" else 0o100644
        out += b"070707" + b"".join(
            b"%06o" % f for f in (1, ino, mode, 0, 0, 1, 0))
        out += b"%011o%06o%011o" % (1000000000, len(nm), len(data))
        out += nm + data
    return out


def le32(n):
    return struct.pack("<I", n & 0xFFFFFFFF)


def le64(n):
    return struct.pack("<Q", n & 0xFFFFFFFFFFFFFFFF)


# -------------------------------------------------------------------- gzip

def deflate(data, level=9):
    c = zlib.compressobj(level, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


def gz(data, extra=None, name=None, comment=None, hcrc=False, text=False,
       body=None, crc=None, isize=None, hcrc_xor=0):
    flags = (1 if text else 0) | (2 if hcrc else 0)
    flags |= 4 if extra is not None else 0
    flags |= 8 if name is not None else 0
    flags |= 16 if comment is not None else 0
    head = b"\x1f\x8b\x08" + bytes([flags]) + le32(1000000000) + b"\x02\x03"
    if extra is not None:
        head += struct.pack("<H", len(extra)) + extra
    if name is not None:
        head += name + b"\0"
    if comment is not None:
        head += comment + b"\0"
    if hcrc:
        head += struct.pack("<H", (zlib.crc32(head) & 0xFFFF) ^ hcrc_xor)
    body = deflate(data) if body is None else body
    crc = zlib.crc32(data) if crc is None else crc
    isize = len(data) if isize is None else isize
    return head + body + le32(crc) + le32(isize)


@seed("gzip.valid__all-optional-header-fields")
def _():
    sub = b"AP" + struct.pack("<H", 4) + b"\x01\x02\x03\x04"
    return gz(tar(("a.txt", TEXT), ("b.txt", b"second")), extra=sub,
              name=b"a.tar", comment=b"a comment", hcrc=True, text=True)


@seed("gzip.boundary__24-nested-filters-empty-fields")
def _():
    # 24 gzip layers is the deepest stack below the 25-filter limit.
    data = tar(("n", b"x"))
    body = b"\x00\x00\x00\xff\xff"                       # stored, LEN 0
    body += b"\x00\x01\x00\xfe\xff" + data[:1]           # stored, LEN 1
    body += deflate(data[1:])
    out = gz(data, extra=b"", name=b"", comment=b"", body=body)
    for _i in range(23):
        out = gz(out)
    return out


@seed("gzip.semantic__wrong-crcs-and-isize-then-member")
def _():
    data = tar(("a.txt", TEXT))
    return (gz(data[:700], name=b"part1", hcrc=True, hcrc_xor=0x5555,
               crc=0xDEADBEEF, isize=3) + gz(data[700:]))


@seed("gzip.malformed__reserved-deflate-block-type")
def _():
    data = tar(("a.txt", TEXT))
    body = b"\x00" + struct.pack("<HH", 600, 600 ^ 0xFFFF) + data[:600]
    body += b"\x07" + deflate(data[600:])
    return gz(data, body=body)


@seed("gzip.truncated__second-member-extra-field")
def _():
    data = tar(("a.txt", TEXT))
    second = gz(data[800:], extra=b"XX\x20\x00" + b"e" * 32, name=b"two")
    return gz(data[:800], name=b"one") + second[:24]


@seed("gzip.oversized__isize-max-and-huge-tar-entry")
def _():
    data = tar(("huge.bin", TEXT, 1 << 40), fmt=tarfile.GNU_FORMAT)
    return gz(data, isize=0xFFFFFFFF)


# ------------------------------------------------------------------- bzip2

def set_bits(data, pos, width, value):
    n = int.from_bytes(data, "big")
    shift = len(data) * 8 - pos - width
    mask = ((1 << width) - 1) << shift
    return ((n & ~mask) | (value << shift)).to_bytes(len(data), "big")


def get_bits(data, pos, width):
    n = int.from_bytes(data, "big")
    return (n >> (len(data) * 8 - pos - width)) & ((1 << width) - 1)


# Bit positions inside the first block: randomised flag 112,
# origPtr 113..136, used-symbol map 137..152, then 16 bits per used range.

@seed("bzip2.valid__two-streams-different-levels")
def _():
    data = tar(("a.txt", TEXT), ("noise", NOISE))
    return bz2.compress(data[:1000], 1) + bz2.compress(data[1000:], 9)


@seed("bzip2.boundary__level1-block-full-plus-one")
def _():
    # A level 1 block holds 100000 - 19 bytes; one more opens a new block.
    size = 100000 - 19 + 1
    data = (b"abcdefghijklmnopqrstuvwxyz\n" * (size // 27 + 1))[:size]
    empty = b"BZh9\x17\x72\x45\x38\x50\x90" + bytes(4)
    return bz2.compress(data, 1) + empty


@seed("bzip2.semantic__wrong-block-crc")
def _():
    data = bytearray(bz2.compress(cpio_newc(("a.txt", TEXT)), 5))
    data[10] ^= 0xFF
    data[13] ^= 0x01
    return bytes(data)


@seed("bzip2.malformed__seven-huffman-groups")
def _():
    data = bz2.compress(tar(("a.txt", TEXT)), 9)
    used = get_bits(data, 137, 16).bit_count()
    return set_bits(data, 153 + 16 * used, 3, 7)


@seed("bzip2.truncated__second-stream-block-data")
def _():
    data = tar(("noise", NOISE), ("a.txt", TEXT))
    second = bz2.compress(data[600:], 3)
    return bz2.compress(data[:600], 2) + second[:len(second) // 2]


@seed("bzip2.oversized__origptr-beyond-small-block")
def _():
    data = bz2.compress(tar(("a.txt", b"small")), 9)
    return set_bits(data, 113, 24, 899999)


# ---------------------------------------------------------------- compress

class Lzw:
    """Emits codes while tracking the code width used by the decoder."""

    def __init__(self, maxbits=16, block=True):
        self.maxbits = maxbits
        self.maxcode = 1 << maxbits
        self.block = block
        self.acc = 0
        self.nbits = 0
        self.reset()

    def reset(self):
        self.width = 9
        self.free = 257 if self.block else 256
        self.end = 511
        self.first = True
        self.section = 0

    def put(self, code):
        self.acc |= code << self.nbits
        self.nbits += self.width
        self.section += self.width

    def emit(self, code):
        self.put(code)
        if self.first:
            self.first = False
        elif self.free < self.maxcode:
            self.free += 1
        if self.free > self.end:
            self.width += 1
            self.section = 0
            if self.width == self.maxbits:
                self.end = self.maxcode
            else:
                self.end = (1 << self.width) - 1

    def clear(self):
        self.put(256)
        # compress pads to a whole group of eight codes after a clear.
        self.nbits += -self.section % (8 * self.width)
        self.reset()

    def done(self):
        head = bytes([0x1F, 0x9D, self.maxbits | (0x80 if self.block else 0)])
        return head + self.acc.to_bytes((self.nbits + 7) // 8, "little")


def lzw(data, maxbits=16, clear_at=None):
    enc = Lzw(maxbits)
    parts = [data] if clear_at is None else [data[:clear_at], data[clear_at:]]
    for index, part in enumerate(parts):
        if index:
            enc.clear()
        table = {bytes([i]): i for i in range(256)}
        nextcode = 257
        w = b""
        for value in part:
            wc = w + bytes([value])
            if wc in table:
                w = wc
                continue
            enc.emit(table[w])
            if nextcode < enc.maxcode:
                table[wc] = nextcode
                nextcode += 1
            w = bytes([value])
        if w:
            enc.emit(table[w])
    return enc.done()


@seed("compress.valid__16-bit-with-clear-code")
def _():
    return lzw(tar(("noise", NOISE), ("a.txt", TEXT)), 16, clear_at=1400)


@seed("compress.boundary__10-bit-table-full")
def _():
    return lzw(tar(("noise", NOISE), ("a.txt", TEXT), ("n2", NOISE[::-1])),
               10)


@seed("compress.semantic__clear-code-without-block-mode")
def _():
    data = bytearray(lzw(tar(("noise", NOISE), ("b", TEXT)), 14, 1300))
    data[2] &= 0x7F
    return bytes(data)


@seed("compress.malformed__code-above-next-free")
def _():
    enc = Lzw(12)
    for value in b"plain bytes before the bad code":
        enc.emit(value)
    enc.emit(400)
    for value in b"after":
        enc.emit(value)
    return enc.done()


@seed("compress.truncated__inside-wide-code")
def _():
    data = lzw(cpio_odc(("noise", NOISE), ("a.txt", TEXT)), 13)
    return data[:3 + 288 + 301]


@seed("compress.oversized__kwkwk-chain-expansion")
def _():
    # Every code names the entry being defined, so each string is one longer.
    enc = Lzw(16)
    enc.emit(ord("A"))
    for code in range(257, 257 + 1500):
        enc.emit(code)
    return enc.done()


# ---------------------------------------------------------------------- xz

def vli(n):
    out = bytearray()
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def xz_block(data, prop=16, sizes=True, uncomp=None, raw=None):
    """One block with a CRC32 check; returns (bytes, unpadded, length)."""
    if raw is None:
        raw = lzma.compress(data, format=lzma.FORMAT_RAW, filters=[
            {"id": lzma.FILTER_LZMA2, "preset": 6, "dict_size": 1 << 20}])
    body = bytes([0xC0 if sizes else 0])
    if sizes:
        body += vli(len(raw)) + vli(len(data) if uncomp is None else uncomp)
    body += b"\x21\x01" + bytes([prop])
    body += bytes(-(len(body) + 1) % 4)
    head = bytes([(len(body) + 1 + 4) // 4 - 1]) + body
    head += le32(zlib.crc32(head))
    block = head + raw + bytes(-len(raw) % 4) + le32(zlib.crc32(data))
    return block, len(head) + len(raw) + 4, len(data)


def xz_stream(blocks, records=None, count=None):
    flags = b"\x00\x01"
    out = b"\xfd7zXZ\x00" + flags + le32(zlib.crc32(flags))
    out += b"".join(b[0] for b in blocks)
    if records is None:
        records = [(b[1], b[2]) for b in blocks]
    index = b"\x00" + vli(len(records) if count is None else count)
    for unpadded, size in records:
        index += vli(unpadded) + vli(size)
    index += bytes(-len(index) % 4)
    index += le32(zlib.crc32(index))
    tail = le32(len(index) // 4 - 1) + flags
    return out + index + le32(zlib.crc32(tail)) + tail + b"YZ"


@seed("xz.valid__delta-x86-sha256-padded-streams")
def _():
    data = tar(("a.txt", TEXT), ("code", b"\xe8\x10\x00\x00\x00\x90" * 40))
    one = lzma.compress(data[:900], check=lzma.CHECK_SHA256, filters=[
        {"id": lzma.FILTER_DELTA, "dist": 4},
        {"id": lzma.FILTER_X86},
        {"id": lzma.FILTER_LZMA2, "preset": 6, "dict_size": 1 << 16}])
    two = lzma.compress(data[900:], check=lzma.CHECK_CRC64, preset=0)
    return one + bytes(4) + two


@seed("xz.boundary__four-filters-min-dict-empty-stream")
def _():
    data = tar(("a.txt", TEXT))
    full = lzma.compress(data, check=lzma.CHECK_NONE, filters=[
        {"id": lzma.FILTER_DELTA, "dist": 256},
        {"id": lzma.FILTER_X86},
        {"id": lzma.FILTER_ARM},
        {"id": lzma.FILTER_LZMA2, "preset": 6, "dict_size": 4096,
         "lc": 0, "lp": 4, "pb": 4}])
    return full + xz_stream([])


@seed("xz.semantic__index-contradicts-blocks")
def _():
    data = cpio_newc(("a.txt", TEXT))
    b1, b2 = xz_block(data[:300]), xz_block(data[300:])
    return xz_stream([b1, b2], records=[(b1[1], b1[2] + 1),
                                        (b2[1] + 4, b2[2])])


@seed("xz.malformed__illegal-lzma2-control-byte")
def _():
    data = tar(("a.txt", TEXT))
    raw = b"\x01" + struct.pack(">H", 511) + data[:512]
    raw += b"\x03" + struct.pack(">H", 511) + data[512:1024] + b"\x00"
    return xz_stream([xz_block(data[:1024], raw=raw)])


@seed("xz.truncated__second-block-data")
def _():
    data = tar(("noise", NOISE), ("a.txt", TEXT))
    b1, b2 = xz_block(data[:700], sizes=False), xz_block(data[700:])
    return xz_stream([b1, b2])[:12 + len(b1[0]) + len(b2[0]) // 2]


@seed("xz.oversized__4gib-dictionary-and-huge-sizes")
def _():
    block = xz_block(tar(("a.txt", b"tiny")), prop=40, uncomp=1 << 62)
    return xz_stream([block], records=[(block[1], 1 << 62)], count=1 << 40)


# -------------------------------------------------------------------- lzma

def alone(data, dict_size=1 << 16, size=None, **props):
    spec = {"id": lzma.FILTER_LZMA1, "preset": 6, "dict_size": dict_size}
    spec.update(props)
    out = lzma.compress(data, format=lzma.FORMAT_ALONE, filters=[spec])
    if size is not None:
        out = out[:5] + le64(size) + out[13:]
    return out


@seed("lzma.valid__lc4-unknown-size-end-marker")
def _():
    return alone(cpio_newc(("a.txt", TEXT), ("b", b"bb")),
                 dict_size=1 << 23, lc=4, lp=0, pb=2)


@seed("lzma.boundary__min-dict-max-lp-pb-exact-size")
def _():
    data = tar(("a.txt", TEXT))
    return alone(data, dict_size=4096, size=len(data), lc=0, lp=4, pb=4)


@seed("lzma.semantic__size-smaller-than-data")
def _():
    return alone(tar(("a.txt", TEXT), ("b", b"lost")), size=700)


@seed("lzma.malformed__range-coder-starts-with-match")
def _():
    data = alone(TEXT)
    return data[:13] + b"\x00\xff\xff\xff\xff" + data[18:]


@seed("lzma.truncated__inside-pax-tar-data")
def _():
    data = alone(tar(("dir/" + "\u00e9" * 70 + ".txt", NOISE),
                     fmt=tarfile.PAX_FORMAT))
    return data[:len(data) * 3 // 5]


@seed("lzma.oversized__64mib-dict-huge-size")
def _():
    data = alone(tar(("a.txt", b"tiny")), size=1 << 62)
    return data[:1] + le32(0x04000000) + data[5:]


# -------------------------------------------------------------------- lzip

def lz(data, version=1, dcode=16, crc=None, size=None, msize=None):
    body = alone(data, dict_size=4096)[13:]
    out = b"LZIP" + bytes([version, dcode]) + body
    out += le32(zlib.crc32(data) if crc is None else crc)
    out += le64(len(data) if size is None else size)
    if version >= 1:
        out += le64(len(out) + 8 if msize is None else msize)
    return out


@seed("lzip.valid__two-members-fractional-dict")
def _():
    data = tar(("a.txt", TEXT), ("b.txt", b"second member"))
    return lz(data[:900], dcode=16 | (3 << 5)) + lz(data[900:], dcode=20)


@seed("lzip.boundary__min-dict-then-empty-member")
def _():
    return lz(tar(("a.txt", TEXT)), dcode=12) + lz(b"", dcode=12) + \
        lz(b"\0", dcode=13)


@seed("lzip.semantic__wrong-data-and-member-size")
def _():
    data = cpio_odc(("a.txt", TEXT))
    return lz(data[:400], size=401, msize=26) + lz(data[400:])


@seed("lzip.malformed__second-member-version-2")
def _():
    data = tar(("a.txt", TEXT))
    return lz(data[:800]) + lz(data[800:], version=2)


@seed("lzip.truncated__version-0-trailer")
def _():
    return lz(tar(("old.txt", TEXT)), version=0)[:-7]


@seed("lzip.oversized__max-dict-code-huge-sizes")
def _():
    return lz(tar(("a.txt", b"tiny")), dcode=27 | (7 << 5),
              size=1 << 60, msize=(1 << 63) - 1)


# --------------------------------------------------------------------- lz4

M32 = 0xFFFFFFFF
P1, P2, P3, P4, P5 = (2654435761, 2246822519, 3266489917, 668265263,
                      374761393)


def rotl(x, r):
    x &= M32
    return ((x << r) | (x >> (32 - r))) & M32


def xxh32(data):
    n = len(data)
    pos = 0
    if n >= 16:
        v = [(P1 + P2) & M32, P2, 0, -P1 & M32]
        while pos + 16 <= n:
            lanes = struct.unpack_from("<4I", data, pos)
            for i in range(4):
                v[i] = rotl(v[i] + lanes[i] * P2, 13) * P1 & M32
            pos += 16
        h = rotl(v[0], 1) + rotl(v[1], 7) + rotl(v[2], 12) + rotl(v[3], 18)
    else:
        h = P5
    h = (h + n) & M32
    while pos + 4 <= n:
        lane = struct.unpack_from("<I", data, pos)[0]
        h = rotl(h + lane * P3, 17) * P4 & M32
        pos += 4
    while pos < n:
        h = rotl(h + data[pos] * P5, 11) * P1 & M32
        pos += 1
    h ^= h >> 15
    h = h * P2 & M32
    h ^= h >> 13
    h = h * P3 & M32
    return h ^ (h >> 16)


def lz4_len(n):
    """Extension bytes for a length whose nibble is already 15."""
    return b"\xff" * (n // 255) + bytes([n % 255])


def lz4_seq(literals, offset=None, mlen=0):
    nlit = len(literals)
    token = min(nlit, 15) << 4
    if offset is not None:
        token |= min(mlen - 4, 15)
    out = bytes([token])
    if nlit >= 15:
        out += lz4_len(nlit - 15)
    out += literals
    if offset is not None:
        out += struct.pack("<H", offset)
        if mlen - 4 >= 15:
            out += lz4_len(mlen - 4 - 15)
    return out


def lz4_block(data, prefix=b""):
    buf = prefix + data
    end = len(buf)
    table = {}
    for i in range(max(0, len(prefix) - 3)):
        table[buf[i:i + 4]] = i
    out = []
    pos = anchor = len(prefix)
    while pos <= end - 12:
        key = buf[pos:pos + 4]
        cand = table.get(key)
        table[key] = pos
        if cand is None or pos - cand > 65535:
            pos += 1
            continue
        mlen = 4
        while pos + mlen < end - 5 and buf[cand + mlen] == buf[pos + mlen]:
            mlen += 1
        out.append(lz4_seq(buf[anchor:pos], pos - cand, mlen))
        pos += mlen
        anchor = pos
    out.append(lz4_seq(buf[anchor:]))
    return b"".join(out)


def lz4_frame(chunks, bd=4, indep=True, bsum=False, csize=None, csum=None,
              stored=()):
    flg = 0x40 | (0x20 if indep else 0) | (0x10 if bsum else 0)
    flg |= (0x08 if csize is not None else 0)
    flg |= (0x04 if csum is not None else 0)
    desc = bytes([flg, bd << 4])
    if csize is not None:
        desc += le64(csize)
    out = le32(0x184D2204) + desc + bytes([(xxh32(desc) >> 8) & 0xFF])
    done = b""
    for i, chunk in enumerate(chunks):
        if i in stored:
            block, size = chunk, len(chunk) | 0x80000000
        else:
            block = lz4_block(chunk, b"" if indep else done[-65535:])
            size = len(block)
        out += le32(size) + block
        if bsum:
            out += le32(xxh32(block))
        done += chunk
    out += le32(0)
    if csum is not None:
        out += le32(csum)
    return out


def lz4_legacy(*chunks):
    out = le32(0x184C2102)
    for chunk in chunks:
        block = lz4_block(chunk)
        out += le32(len(block)) + block
    return out


def lz4_skippable(payload, size=None, nibble=0):
    return (le32(0x184D2A50 + nibble)
            + le32(len(payload) if size is None else size) + payload)


@seed("lz4.valid__linked-blocks-skippable-then-legacy")
def _():
    data = tar(("a.txt", TEXT), ("b.txt", TEXT[::-1]))
    head, rest = data[:1500], data[1500:]
    frame = lz4_frame([head[:800], head[800:]], indep=False, bsum=True,
                      csize=len(head), csum=xxh32(head))
    return frame + lz4_skippable(b"user metadata", nibble=3) + \
        lz4_legacy(rest)


@seed("lz4.boundary__full-64k-block-then-one-byte-block")
def _():
    data = tar(("zeros", bytes(65536 - 512)))
    return lz4_frame([data[:65536], data[65536:65537], data[65537:]],
                     bd=4, csum=xxh32(data), stored=(1,))


@seed("lz4.semantic__wrong-content-size-and-checksum")
def _():
    data = cpio_newc(("a.txt", TEXT))
    return lz4_frame([data], bd=5, csize=5, csum=xxh32(b"other data"))


@seed("lz4.malformed__legacy-offset-before-start")
def _():
    good = lz4_block(tar(("a.txt", TEXT)))
    bad = lz4_seq(b"literals", 4096, 40) + lz4_seq(b"tail-bytes")
    return (le32(0x184C2102) + le32(len(good)) + good
            + le32(len(bad)) + bad)


@seed("lz4.truncated__legacy-second-block")
def _():
    data = tar(("noise", NOISE), ("a.txt", TEXT))
    whole = lz4_legacy(data[:1000], data[1000:])
    first = 4 + 4 + len(lz4_block(data[:1000]))
    return whole[:first + 4 + (len(whole) - first - 4) // 2]


@seed("lz4.oversized__huge-content-size-and-skippable")
def _():
    data = tar(("a.txt", b"tiny"))
    return lz4_frame([data[:1000]], bd=7, csize=(1 << 63) - 1) + \
        lz4_skippable(b"short", size=0xFFFFFFF0, nibble=15) + \
        lz4_frame([data[1000:]], bd=6)


# ---------------------------------------------------------------------- uu

def uu_line(data):
    def enc(v):
        return 0x60 if v == 0 else 0x20 + v
    out = bytearray([enc(len(data))])
    for i in range(0, len(data), 3):
        a, b, c = data[i:i + 3].ljust(3, b"\0")
        out += bytes([enc(a >> 2), enc((a & 3) << 4 | b >> 4),
                      enc((b & 15) << 2 | c >> 6), enc(c & 63)])
    return bytes(out) + b"\n"


def uu_lines(data, width=45):
    return [uu_line(data[i:i + width]) for i in range(0, len(data), width)]


def uu(data, name=b"a.bin", mode=b"644"):
    return (b"begin " + mode + b" " + name + b"\n"
            + b"".join(uu_lines(data)) + b"`\nend\n")


def b64_lines(data):
    return [base64.b64encode(data[i:i + 45]) + b"\n"
            for i in range(0, len(data), 45)]


def uu64(data, name=b"a.bin"):
    return (b"begin-base64 644 " + name + b"\n"
            + b"".join(b64_lines(data)) + b"====\n")


@seed("uu.valid__mail-text-uu-then-base64-of-gzip")
def _():
    data = gz(tar(("a.txt", TEXT), ("noise", NOISE[:300])))
    mail = b"From: user@example.com\nSubject: archive\n\nSee below.\n\n"
    return mail + uu(data[:270]) + b"\nnext part\n" + uu64(data[270:])


@seed("uu.boundary__line-lengths-1-2-3-62-63")
def _():
    data = cpio_odc(("a.txt", TEXT[:200]))
    out = b"begin 000 x\n" + uu_line(data[:45]) + uu_line(data[45:90])
    pos = 90
    widths = [63, 1, 62, 2, 3]
    i = 0
    while pos < len(data):
        width = widths[i % len(widths)]
        out += uu_line(data[pos:pos + width])
        pos += width
        i += 1
    return out + b"`\nend\n"


@seed("uu.semantic__length-char-contradicts-line")
def _():
    lines = uu_lines(tar(("a.txt", TEXT[:400])))
    lines[4] = b"M" + lines[4][1:21] + b"\n"      # announces 45, holds 15
    lines[6] = b"#" + lines[6][1:]                # announces 3, holds 45
    return b"begin 644 a.tar\n" + b"".join(lines) + b"`\nend\n"


@seed("uu.malformed__base64-bad-characters-wrong-end")
def _():
    lines = b64_lines(bz2.compress(tar(("noise", NOISE[:400]))))
    lines[3] = lines[3][:10] + b"!\x80*" + lines[3][13:]
    lines[5] = b"==" + lines[5][2:]
    return (b"begin-base64 644 a.tar.bz2\n" + b"".join(lines)
            + b"`\nend\n")


@seed("uu.truncated__base64-inside-quantum")
def _():
    data = uu64(lzw(tar(("a.txt", TEXT))), name=b"a.tar.Z")
    cut = len(data) * 2 // 3
    start = data.rfind(b"\n", 0, cut) + 1
    return data[:start + 22]


@seed("uu.oversized__huge-tar-entry-and-empty-long-lines")
def _():
    data = tar(("huge", TEXT[:90], 1 << 50), fmt=tarfile.GNU_FORMAT)[:1024]
    return (b"begin 777 huge.tar\n" + b"".join(uu_lines(data))
            + b"_\n" * 3 + b"_!!!!\n")


# --------------------------------------------------------------------- rpm

INT32, STRING, BIN, I18N = 4, 6, 7, 9


def rpm_lead(name=b"demo-1.0-1", major=3, kind=0):
    return struct.pack(">4sBBHH66sHH16s", b"\xed\xab\xee\xdb", major, 0,
                       kind, 1, name, 1, 5, b"")


def rpm_header(entries, nindex=None, hsize=None, magic=b"\x8e\xad\xe8\x01"):
    index = store = b""
    for tag, kind, value in entries:
        if kind == INT32:
            store += bytes(-len(store) % 4)
            count, raw = len(value), struct.pack(">%dI" % len(value), *value)
        elif kind == BIN:
            count, raw = len(value), value
        else:
            count, raw = 1, value + b"\0"
        index += struct.pack(">IIII", tag, kind, len(store), count)
        store += raw
    nindex = len(entries) if nindex is None else nindex
    hsize = len(store) if hsize is None else hsize
    return magic + bytes(4) + struct.pack(">II", nindex, hsize) + index + store


def rpm_signature(header, payload, **kw):
    both = header + payload
    sig = rpm_header([
        (269, STRING, hashlib.sha1(header).hexdigest().encode()),
        (1000, INT32, [len(both)]),
        (1004, BIN, hashlib.md5(both).digest()),
    ], **kw)
    return sig + bytes(-len(sig) % 8)


def rpm_tags(compressor, extra=()):
    return [
        (1000, STRING, b"demo"),
        (1001, STRING, b"1.0"),
        (1002, STRING, b"1"),
        (1004, I18N, b"Demo package"),
        (1009, INT32, [len(TEXT)]),
        (1021, STRING, b"linux"),
        (1022, STRING, b"noarch"),
        (1124, STRING, b"cpio"),
        (1125, STRING, compressor),
        (1126, STRING, b"9"),
    ] + list(extra)


@seed("rpm.valid__binary-gzip-newc-cpio")
def _():
    payload = gz(cpio_newc(("./usr/share/demo.txt", TEXT), ("./b", b"b")))
    header = rpm_header(rpm_tags(b"gzip"))
    return rpm_lead() + rpm_signature(header, payload) + header + payload


@seed("rpm.boundary__source-package-empty-headers")
def _():
    payload = bz2.compress(cpio_odc(("demo.spec", TEXT)))
    empty = rpm_header([])
    return rpm_lead(major=4, kind=1) + empty + empty + payload


@seed("rpm.semantic__short-store-size-wrong-compressor-tag")
def _():
    # The store is 16 bytes longer than announced. Those bytes are zero, so
    # the reader takes them as padding and still reaches the xz payload.
    payload = lzma.compress(cpio_newc(("./a.txt", TEXT)))
    tags = rpm_tags(b"bzip2", [(1146, BIN, bytes(16))])
    real = rpm_header(tags)
    store = len(real) - 16 - 16 * len(tags)
    header = rpm_header(tags, hsize=store - 16)
    return (rpm_lead() + rpm_signature(b"wrong", payload) + header + payload)


@seed("rpm.malformed__bad-signature-header-magic")
def _():
    payload = gz(cpio_newc(("./a.txt", TEXT)))
    header = rpm_header(rpm_tags(b"gzip"))
    sig = rpm_signature(header, payload, magic=b"\x8e\xad\xe9\x01")
    return rpm_lead() + sig + header + payload


@seed("rpm.truncated__inside-main-header-index")
def _():
    payload = gz(cpio_newc(("./a.txt", TEXT)))
    header = rpm_header(rpm_tags(b"gzip"))
    front = rpm_lead() + rpm_signature(header, payload)
    return front + header[:16 + 16 * 4 + 7]


@seed("rpm.oversized__huge-index-count-and-store")
def _():
    payload = alone(cpio_newc(("./a.txt", TEXT)), dict_size=1 << 20)
    header = rpm_header(rpm_tags(b"lzma"), nindex=0x0FFFFFFF,
                        hsize=0x7FFFFFFF)
    return rpm_lead() + rpm_signature(header, payload) + header + payload


# -------------------------------------------------------------------- main

def main():
    if len(sys.argv) != 2:
        print("usage: %s OUTPUT_DIRECTORY" % sys.argv[0], file=sys.stderr)
        return 2
    outdir = sys.argv[1]
    written = 0
    for name, func in SEEDS:
        try:
            data = func()
            if len(data) >= 65536:
                raise ValueError("seed too large: %d bytes" % len(data))
            with open(os.path.join(outdir, name), "wb") as handle:
                handle.write(data)
            written += 1
        except Exception as exc:
            print("%s: %s: %s" % (name, type(exc).__name__, exc),
                  file=sys.stderr)
    print("wrote %d of %d seeds" % (written, len(SEEDS)))
    return 0 if written else 1


if __name__ == "__main__":
    sys.exit(main())
```