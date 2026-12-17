```python
#!/usr/bin/env python3
"""Generate seed files for fuzzing libarchive's read filters."""
import base64
import bz2
import hashlib
import lzma
import os
import struct
import sys
import traceback
import zlib

SEEDS = []


def seed(name):
    def register(func):
        SEEDS.append((name, func))
        return func
    return register


# --------------------------------------------------------------------------
# Payloads: text, tar, cpio
# --------------------------------------------------------------------------

WORDS = ("archive entry header block filter stream offset length window "
         "symbol table prefix suffix member record index footer").split()


def text(n, state=1):
    """Deterministic, moderately compressible text of n bytes."""
    out = bytearray()
    while len(out) < n:
        state = (state * 1103515245 + 12345) & 0x7FFFFFFF
        out += WORDS[(state >> 12) % len(WORDS)].encode()
        out += b"\n" if (state >> 20) % 9 == 0 else b" "
        if (state >> 8) % 5 == 0:
            out += b"%d " % (state >> 16)
    return bytes(out[:n])


def pad(data, n):
    return data + b"\0" * (-len(data) % n)


def tar_header(name, size, typ=b"0", mode=0o644, link=b"", gnu=False,
               size_raw=None):
    size_field = size_raw if size_raw is not None else b"%011o\0" % size
    head = name.ljust(100, b"\0")
    head += b"%07o\0" % mode + b"%07o\0" % 1000 + b"%07o\0" % 1000
    head += size_field + b"%011o\0" % 1700000000
    tail = typ + link.ljust(100, b"\0")
    tail += b"ustar  \0" if gnu else b"ustar\x0000"
    tail += b"user".ljust(32, b"\0") + b"user".ljust(32, b"\0")
    tail += b"%07o\0" % 0 + b"%07o\0" % 0
    tail = tail.ljust(512 - 156, b"\0")
    total = sum(head) + 8 * 32 + sum(tail)
    return head + b"%06o\0 " % total + tail


def tar_file(name, data, **kw):
    return tar_header(name, len(data), **kw) + pad(data, 512)


TAR_END = b"\0" * 1024


def tar_basic(content=b"hello, world\n"):
    return (tar_header(b"dir/", 0, b"5", 0o755)
            + tar_file(b"dir/hello.txt", content)
            + tar_header(b"dir/link", 0, b"2", 0o777, b"hello.txt")
            + TAR_END)


def pax_record(key, value):
    body = b" " + key + b"=" + value + b"\n"
    n = len(body)
    while len(b"%d" % n) + len(body) != n:
        n = len(b"%d" % n) + len(body)
    return b"%d" % n + body


def cpio_newc_entry(name, data, mode=0o100644, ino=1, crc=False, size=None):
    fields = [ino, mode, 1000, 1000, 1, 1700000000,
              len(data) if size is None else size,
              0, 0, 0, 0, len(name) + 1,
              sum(data) & 0xFFFFFFFF if crc else 0]
    head = b"070702" if crc else b"070701"
    head += b"".join(b"%08x" % f for f in fields)
    return pad(head + name + b"\0", 4) + pad(data, 4)


def cpio_newc(files, crc=False):
    out = b""
    for i, (name, data, mode) in enumerate(files, 1):
        out += cpio_newc_entry(name, data, mode, i, crc)
    return out + cpio_newc_entry(b"TRAILER!!!", b"", 0, 0, crc)


def cpio_basic(crc=False):
    return cpio_newc([(b"./usr", b"", 0o040755),
                      (b"./usr/readme", b"packaged file\n", 0o100644),
                      (b"./usr/link", b"readme", 0o120777)], crc)


def cpio_odc(files):
    out = b""
    entries = list(files) + [(b"TRAILER!!!", b"", 0)]
    for i, (name, data, mode) in enumerate(entries, 1):
        out += b"070707%06o%06o%06o%06o%06o%06o%06o%011o%06o%011o" % (
            1, i, mode, 1000, 1000, 1, 0, 1700000000,
            len(name) + 1, len(data))
        out += name + b"\0" + data
    return out


# --------------------------------------------------------------------------
# gzip
# --------------------------------------------------------------------------

def deflate(data):
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


def stored(data, final, length=None):
    n = len(data) if length is None else length
    return struct.pack("<BHH", int(final), n, n ^ 0xFFFF) + data


def gz(data, body=None, extra=None, name=None, comment=None, hcrc=False,
       bad_hcrc=False, crc=None, isize=None):
    flags = ((2 if hcrc else 0) | (4 if extra is not None else 0)
             | (8 if name is not None else 0)
             | (16 if comment is not None else 0))
    head = struct.pack("<BBBBIBB", 0x1F, 0x8B, 8, flags, 1700000000, 2, 3)
    if extra is not None:
        head += struct.pack("<H", len(extra)) + extra
    if name is not None:
        head += name + b"\0"
    if comment is not None:
        head += comment + b"\0"
    if hcrc:
        value = zlib.crc32(head) & 0xFFFF
        head += struct.pack("<H", value ^ (0x5555 if bad_hcrc else 0))
    if body is None:
        body = deflate(data)
    return head + body + struct.pack(
        "<II", zlib.crc32(data) if crc is None else crc,
        len(data) & 0xFFFFFFFF if isize is None else isize)


@seed("gzip.valid__all-optional-fields-two-members")
def _():
    data = tar_basic(text(700))
    extra = b"AP" + struct.pack("<H", 6) + b"abcdef"
    return (gz(data[:900], extra=extra, name=b"sample.tar",
               comment=b"first member", hcrc=True)
            + gz(data[900:]))


@seed("gzip.boundary__zero-extra-empty-name-stored-0-and-1")
def _():
    body = stored(b"", False) + stored(b"x", False) + stored(b"", True)
    return gz(b"x", body=body, extra=b"", name=b"", comment=b"")


@seed("gzip.semantic__wrong-header-crc-data-crc-and-isize")
def _():
    data = cpio_basic()
    return gz(data, name=b"a.cpio", hcrc=True, bad_hcrc=True,
              crc=0xDEADBEEF, isize=len(data) - 1)


@seed("gzip.malformed__reserved-deflate-block-type")
def _():
    data = tar_basic()
    return gz(data, body=stored(data[:1100], False) + b"\x07" + b"\xff" * 16)


@seed("gzip.truncated__second-member-inside-comment")
def _():
    data = tar_basic()
    second = gz(data[1024:], extra=b"XY\x02\0zz", name=b"part2",
                comment=b"a comment that is cut off")
    return gz(data[:1024]) + second[:second.index(b"comment") + 4]


@seed("gzip.oversized__stored-block-65535-and-isize-max")
def _():
    data = tar_header(b"big.bin", 0o77777777777) + b"only a little data"
    return gz(data, body=stored(data, True, 0xFFFF), isize=0xFFFFFFFF)


# --------------------------------------------------------------------------
# bzip2
# --------------------------------------------------------------------------

def to_bits(data):
    return bin(int.from_bytes(b"\x01" + data, "big"))[3:]


def from_bits(bits):
    return int(bits, 2).to_bytes(len(bits) // 8, "big")


# Bit offsets in a stream: 112 = "randomised" flag, 113..136 = origPtr.

@seed("bzip2.valid__two-streams-second-randomised")
def _():
    data = cpio_odc([(b"a.txt", text(300), 0o100644),
                     (b"b.txt", text(120, 7), 0o100600)])
    cut = len(data) - 350
    # Derandomising first touches a byte after offset 600, so a short block
    # decodes unchanged and its CRC stays correct.
    bits = to_bits(bz2.compress(data[cut:], 9))
    return (bz2.compress(data[:cut], 1)
            + from_bits(bits[:112] + "1" + bits[113:]))


@seed("bzip2.boundary__empty-stream-one-byte-and-run-limits")
def _():
    runs = (b"a" * 3 + b"b" * 4 + b"c" * 5 + b"d" * 258 + b"e" * 259
            + b"f" * 260)
    return bz2.compress(b"", 9) + bz2.compress(b"x", 1) + bz2.compress(runs, 1)


@seed("bzip2.semantic__wrong-combined-crc")
def _():
    bits = to_bits(bz2.compress(tar_basic(), 5))
    magic = to_bits(bytes.fromhex("177245385090"))
    at = bits.rindex(magic) + 48
    crc = "".join("1" if b == "0" else "0" for b in bits[at:at + 32])
    return from_bits(bits[:at] + crc + bits[at + 32:])


@seed("bzip2.malformed__origptr-out-of-range-in-second-stream")
def _():
    data = tar_basic(text(400))
    bits = to_bits(bz2.compress(data[1024:], 1))
    return (bz2.compress(data[:1024], 1)
            + from_bits(bits[:113] + "1" * 24 + bits[137:]))


@seed("bzip2.truncated__inside-huffman-data")
def _():
    first = bz2.compress(text(200), 2)
    second = bz2.compress(text(3000, 5), 2)
    return first + second[:len(second) * 2 // 3]


@seed("bzip2.oversized__level-9-gnu-tar-base256-size")
def _():
    size = b"\x80" + (1 << 60).to_bytes(11, "big")
    data = tar_header(b"huge.bin", 0, gnu=True, size_raw=size) + text(600)
    return bz2.compress(data, 9)


# --------------------------------------------------------------------------
# compress (.Z)
# --------------------------------------------------------------------------

class Lzw:
    """LZW writer that follows the code width changes of the decoder."""

    def __init__(self, maxbits=16, block=True):
        self.maxbits = maxbits
        self.maxcode = 1 << maxbits
        self.block = block
        self.out = bytearray([0x1F, 0x9D, maxbits | (0x80 if block else 0)])
        self.acc = self.nacc = 0
        self.reset()

    def reset(self):
        self.bits = 9
        self.section_end = 511
        self.free = 257 if self.block else 256
        self.have_old = False
        self.table = {bytes([i]): i for i in range(256)}
        self.next = self.free
        self.section = len(self.out)

    def raw(self, code):
        self.acc |= code << self.nacc
        self.nacc += self.bits
        while self.nacc >= 8:
            self.out.append(self.acc & 0xFF)
            self.acc >>= 8
            self.nacc -= 8

    def flush(self):
        if self.nacc:
            self.out.append(self.acc & 0xFF)
        self.acc = self.nacc = 0

    def put(self, code):
        self.raw(code)
        if self.have_old and self.free < self.maxcode:
            self.free += 1
        self.have_old = True
        if self.free > self.section_end:
            self.bits += 1
            self.section = len(self.out)
            self.section_end = (self.maxcode if self.bits == self.maxbits
                                else (1 << self.bits) - 1)

    def feed(self, data):
        """Encode data; call at most once between resets."""
        w = b""
        for value in data:
            c = bytes([value])
            if w + c in self.table:
                w += c
                continue
            self.put(self.table[w])
            if self.next < self.maxcode:
                self.table[w + c] = self.next
                self.next += 1
            w = c
        if w:
            self.put(self.table[w])
        return self

    def clear(self):
        self.raw(256)
        self.flush()
        while (len(self.out) - self.section) % self.bits:
            self.out.append(0)
        self.reset()
        return self

    def finish(self):
        self.flush()
        return bytes(self.out)


@seed("compress.valid__16-bit-width-changes-and-clear-code")
def _():
    data = tar_basic(text(5000))
    cut = 4000
    return Lzw(16).feed(data[:cut]).clear().feed(data[cut:]).finish()


@seed("compress.boundary__maxbits-9-table-full")
def _():
    return Lzw(9).feed(tar_basic(text(1800, 3))).finish()


@seed("compress.semantic__block-mode-data-without-block-flag")
def _():
    data = cpio_basic()
    out = bytearray(Lzw(12).feed(data[:200]).clear().feed(data[200:]).finish())
    out[2] &= 0x7F
    return bytes(out)


@seed("compress.malformed__undefined-code-after-clear")
def _():
    data = tar_basic()
    z = Lzw(14).feed(data[:1100]).clear()
    z.raw(300)
    z.raw(65)
    z.raw(511)
    return z.finish()


@seed("compress.truncated__inside-padding-after-clear")
def _():
    z = Lzw(13)
    z.feed(text(301, 9))
    # Make sure that the clear code is followed by several padding bytes.
    while (len(z.out) - z.section) % z.bits != 1:
        z.put(65)
    start = len(z.out)
    z.clear()
    return bytes(z.out[:start + 4])


@seed("compress.oversized__no-block-mode-kwkwk-cpio-4gib")
def _():
    data = cpio_newc_entry(b"big", b"A" * 20000, size=0xFFFFFFFF)
    return Lzw(16, block=False).feed(data).finish()


# --------------------------------------------------------------------------
# xz
# --------------------------------------------------------------------------

def le32(n):
    return struct.pack("<I", n & 0xFFFFFFFF)


def vli(n):
    out = bytearray()
    while n >= 0x80:
        out.append(n & 0x7F | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def xz_check(kind, data):
    if kind == 0:
        return b""
    if kind == 1:
        return le32(zlib.crc32(data))
    if kind == 10:
        return hashlib.sha256(data).digest()
    raise ValueError(kind)


LZ2 = {"id": lzma.FILTER_LZMA2, "dict_size": 4096}


def xz_block(data, chain=(), check=1, sizes=False, dict_prop=0, usize=None,
             flag_bits=0, last_id=0x21):
    """Return (block bytes, unpadded size, uncompressed size)."""
    filters = list(chain) + [LZ2]
    packed = lzma.compress(data, format=lzma.FORMAT_RAW, filters=filters)
    flags = len(filters) - 1 | (0xC0 if sizes else 0) | flag_bits
    body = bytes([flags])
    if sizes:
        body += vli(len(packed))
        body += vli(len(data) if usize is None else usize)
    for f in filters:
        if f["id"] == lzma.FILTER_LZMA2:
            body += vli(last_id) + bytes([1, dict_prop])
        elif f["id"] == lzma.FILTER_DELTA:
            body += bytes([3, 1, f["dist"] - 1])
        else:
            body += bytes([f["id"], 0])
    body = b"\0" + body
    body = bytearray(pad(body, 4))
    body[0] = (len(body) + 4) // 4 - 1
    header = bytes(body) + le32(zlib.crc32(bytes(body)))
    chk = xz_check(check, data)
    return (header + pad(packed, 4) + chk,
            len(header) + len(packed) + len(chk), len(data))


def xz_index(records):
    index = b"\0" + vli(len(records))
    for unpadded, usize in records:
        index += vli(unpadded) + vli(usize)
    index = pad(index, 4)
    return index + le32(zlib.crc32(index))


def xz_stream(blocks, check=1, records=None):
    flags = bytes([0, check])
    if records is None:
        records = [(b[1], b[2]) for b in blocks]
    index = xz_index(records)
    tail = le32(len(index) // 4 - 1) + flags
    return (b"\xfd7zXZ\0" + flags + le32(zlib.crc32(flags))
            + b"".join(b[0] for b in blocks) + index
            + le32(zlib.crc32(tail)) + tail + b"YZ")


@seed("xz.valid__delta-and-x86-blocks-sha256-padding-second-stream")
def _():
    code = b"".join(b"\x55\xe8" + le32(i * 64) + b"\x90\xc3"
                    for i in range(60))
    data = tar_basic(code)
    a, b = 700, 1500
    first = xz_stream([
        xz_block(data[:a], [{"id": lzma.FILTER_DELTA, "dist": 4}], 10, True),
        xz_block(data[a:b], [{"id": lzma.FILTER_X86}], 10)], 10)
    second = xz_stream([xz_block(data[b:], (), 0)], 0)
    return first + b"\0" * 8 + second


@seed("xz.boundary__no-blocks-then-four-filters-delta-256")
def _():
    chain = [{"id": lzma.FILTER_DELTA, "dist": 256},
             {"id": lzma.FILTER_ARM},
             {"id": lzma.FILTER_DELTA, "dist": 1}]
    return xz_stream([]) + xz_stream([xz_block(cpio_basic(), chain)])


@seed("xz.semantic__index-records-contradict-blocks")
def _():
    data = tar_basic()
    blocks = [xz_block(data[:1024]), xz_block(data[1024:])]
    records = [(blocks[0][1], blocks[0][2] + 1),
               (blocks[1][1] + 4, blocks[1][2])]
    return xz_stream(blocks, 1, records)


@seed("xz.malformed__unknown-filter-id-in-second-block")
def _():
    data = tar_basic()
    return xz_stream([xz_block(data[:1100]),
                      xz_block(data[1100:], last_id=0x3F)])


@seed("xz.truncated__inside-index")
def _():
    data = text(900)
    blocks = [xz_block(data[i:i + 150], check=0) for i in range(0, 900, 150)]
    out = xz_stream(blocks, 0)
    index = xz_index([(b[1], b[2]) for b in blocks])
    return out[:len(out) - 12 - len(index) + 7]


@seed("xz.oversized__block-header-size-2-62-dict-64mib")
def _():
    block = xz_block(tar_basic(), sizes=True, usize=1 << 62, dict_prop=28)
    return xz_stream([block], 1, [(block[1], 1 << 62)])


# --------------------------------------------------------------------------
# lzma (.lzma) and lzip
# --------------------------------------------------------------------------

def lzma_alone(data, lc=3, lp=0, pb=2, dict_size=1 << 16, size=None,
               props=None, dict_field=None):
    """size=None leaves the size field at "unknown"; an end marker follows."""
    raw = lzma.compress(data, format=lzma.FORMAT_ALONE, filters=[
        {"id": lzma.FILTER_LZMA1, "dict_size": dict_size,
         "lc": lc, "lp": lp, "pb": pb}])
    head = bytes([raw[0] if props is None else props])
    head += le32(dict_size if dict_field is None else dict_field)
    head += struct.pack("<Q", 0xFFFFFFFFFFFFFFFF if size is None else size)
    return head + raw[13:]


@seed("lzma.valid__unknown-size-end-marker-nested-gzip-tar")
def _():
    return lzma_alone(gz(tar_basic(text(500)), name=b"inner.tar"))


@seed("lzma.boundary__lc0-lp4-pb4-min-dict-exact-size")
def _():
    data = cpio_basic(crc=True)
    return lzma_alone(data, 0, 4, 4, 4096, size=len(data))


@seed("lzma.semantic__size-field-smaller-than-data")
def _():
    data = tar_basic(text(800))
    return lzma_alone(data, size=1000)


@seed("lzma.malformed__props-224-lc8-lp4")
def _():
    return lzma_alone(tar_basic(), props=224)


@seed("lzma.truncated__inside-range-coded-data")
def _():
    out = lzma_alone(tar_basic(text(2000, 11)), lc=1, lp=1, pb=0)
    return out[:len(out) * 3 // 5]


@seed("lzma.oversized__size-256gib-dict-32mib")
def _():
    data = tar_header(b"big", 0o70000000000) + text(700)
    return lzma_alone(data, size=(1 << 38) - 1, dict_field=0x02000000)


def lzip(data, version=1, dict_code=16, crc=None, dsize=None, msize=None):
    body = lzma_alone(data, dict_size=4096)[13:]
    out = b"LZIP" + bytes([version, dict_code]) + body
    out += le32(zlib.crc32(data) if crc is None else crc)
    out += struct.pack("<Q", len(data) if dsize is None else dsize)
    if version == 1:
        out += struct.pack("<Q", len(out) + 8 if msize is None else msize)
    return out


@seed("lzip.valid__two-members-fractional-dictionary")
def _():
    data = tar_basic(text(900))
    return (lzip(data[:1200], dict_code=16 | 3 << 5)
            + lzip(data[1200:], dict_code=20 | 7 << 5))


@seed("lzip.boundary__min-dict-empty-member-then-one-byte")
def _():
    return lzip(b"", dict_code=12) + lzip(b"x", dict_code=12 | 7 << 5)


@seed("lzip.semantic__wrong-crc-in-first-of-two-members")
def _():
    data = cpio_basic()
    return lzip(data[:150], crc=0x12345678) + lzip(data[150:])


@seed("lzip.malformed__second-member-dictionary-code-11")
def _():
    data = tar_basic()
    return lzip(data[:1024]) + lzip(data[1024:], dict_code=11)


@seed("lzip.truncated__version-0-inside-trailer")
def _():
    return lzip(tar_basic(), version=0)[:-5]


@seed("lzip.oversized__dict-128mib-sizes-near-2-63")
def _():
    return lzip(text(400), dict_code=27, dsize=(1 << 63) - 1,
                msize=(1 << 63) - 1)


# --------------------------------------------------------------------------
# lz4
# --------------------------------------------------------------------------

def xxh32(data, start=0):
    p1, p2, p3, p4, p5 = (2654435761, 2246822519, 3266489917, 668265263,
                          374761393)
    mask = 0xFFFFFFFF

    def rol(x, r):
        return (x << r | x >> 32 - r) & mask

    n = len(data)
    i = 0
    if n >= 16:
        v = [(start + p1 + p2) & mask, (start + p2) & mask, start,
             (start - p1) & mask]
        while i + 16 <= n:
            for k, lane in enumerate(struct.unpack_from("<4I", data, i)):
                v[k] = rol((v[k] + lane * p2) & mask, 13) * p1 & mask
            i += 16
        h = (rol(v[0], 1) + rol(v[1], 7) + rol(v[2], 12)
             + rol(v[3], 18)) & mask
    else:
        h = (start + p5) & mask
    h = (h + n) & mask
    while i + 4 <= n:
        lane = struct.unpack_from("<I", data, i)[0]
        h = rol((h + lane * p3) & mask, 17) * p4 & mask
        i += 4
    while i < n:
        h = rol((h + data[i] * p5) & mask, 11) * p1 & mask
        i += 1
    h ^= h >> 15
    h = h * p2 & mask
    h ^= h >> 13
    h = h * p3 & mask
    return h ^ h >> 16


def lz4_length(n):
    out = b""
    while n >= 255:
        out += b"\xff"
        n -= 255
    return out + bytes([n])


def lz4_sequence(literals, offset=None, match=4):
    lit = len(literals)
    m = match - 4 if offset is not None else 0
    out = bytes([min(lit, 15) << 4 | min(m, 15)])
    if lit >= 15:
        out += lz4_length(lit - 15)
    out += literals
    if offset is not None:
        out += struct.pack("<H", offset)
        if m >= 15:
            out += lz4_length(m - 15)
    return out


def lz4_block(data, prefix=b""):
    buf = prefix + data
    end = len(buf)
    i = anchor = len(prefix)
    table = {buf[k:k + 4]: k for k in range(max(0, i - 3))}
    out = b""
    while i < end - 12:
        key = buf[i:i + 4]
        j = table.get(key)
        table[key] = i
        if j is None or i - j > 65535:
            i += 1
            continue
        m = 4
        while i + m < end - 5 and buf[j + m] == buf[i + m]:
            m += 1
        out += lz4_sequence(buf[anchor:i], i - j, m)
        i += m
        anchor = i
    return out + lz4_sequence(buf[anchor:])


def lz4_descriptor(bd=4, independent=True, block_sum=False, size=None,
                   content_sum=False, dict_id=None):
    flags = (0x40 | (0x20 if independent else 0) | (0x10 if block_sum else 0)
             | (0x08 if size is not None else 0)
             | (0x04 if content_sum else 0)
             | (0x01 if dict_id is not None else 0))
    desc = bytes([flags, bd << 4])
    if size is not None:
        desc += struct.pack("<Q", size)
    if dict_id is not None:
        desc += le32(dict_id)
    return le32(0x184D2204) + desc + bytes([xxh32(desc) >> 8 & 0xFF])


def lz4_put(payload, raw=False, block_sum=False):
    out = le32(len(payload) | (0x80000000 if raw else 0)) + payload
    return out + (le32(xxh32(payload)) if block_sum else b"")


def lz4_skippable(data, n=0):
    return le32(0x184D2A50 + n) + le32(len(data)) + data


@seed("lz4.valid__linked-blocks-checksums-skippable-second-frame")
def _():
    data = tar_basic(text(2500))
    cut = 2400
    out = lz4_descriptor(4, False, True, cut, True)
    for i in range(0, cut, 800):
        out += lz4_put(lz4_block(data[i:i + 800], data[:i]), block_sum=True)
    out += le32(0) + le32(xxh32(data[:cut]))
    out += lz4_skippable(b"user metadata", 5)
    out += lz4_descriptor(5) + lz4_put(data[cut:cut + 100], raw=True)
    return out + lz4_put(lz4_block(data[cut + 100:])) + le32(0)


@seed("lz4.boundary__empty-frame-zero-skip-length-extension-edges")
def _():
    out = lz4_descriptor(4, size=0, content_sum=True)
    out += le32(0) + le32(xxh32(b""))
    out += lz4_skippable(b"", 15)
    block = b""
    for literals, match in ((14, 18), (15, 19), (16, 20), (269, 273),
                            (270, 274), (271, 275)):
        block += lz4_sequence(text(literals, literals), 1, match)
    block += lz4_sequence(b"tail of block")
    out += lz4_descriptor(7) + lz4_put(b"x", raw=True) + lz4_put(block)
    return out + le32(0)


@seed("lz4.semantic__dictionary-id-wrong-size-and-checksums")
def _():
    data = cpio_basic()
    out = lz4_descriptor(6, size=len(data) - 7, content_sum=True,
                         block_sum=True, dict_id=0x01020304)
    block = lz4_block(data)
    out += le32(len(block)) + block + le32(xxh32(block) ^ 1)
    return out + le32(0) + le32(xxh32(data) ^ 0x80000000)


@seed("lz4.malformed__match-offset-before-window")
def _():
    data = tar_basic()
    bad = lz4_sequence(b"abcd", 5000, 40) + lz4_sequence(b"final bytes")
    return (lz4_descriptor(4) + lz4_put(lz4_block(data[:1024]))
            + lz4_put(bad) + le32(0))


@seed("lz4.truncated__legacy-second-block-cut")
def _():
    data = tar_basic(text(1500, 13))
    first, second = lz4_block(data[:1300]), lz4_block(data[1300:])
    return (le32(0x184C2102) + le32(len(first)) + first
            + le32(len(second)) + second[:len(second) // 2])


@seed("lz4.oversized__content-1tib-block-4mib")
def _():
    data = tar_header(b"big", 0o77777777777) + text(200)
    return (lz4_descriptor(7, size=1 << 40) + lz4_put(lz4_block(data))
            + le32(4 << 20) + lz4_block(text(300, 4)))


# --------------------------------------------------------------------------
# uuencode / base64
# --------------------------------------------------------------------------

def uu_char(n):
    return 0x20 + n if n else 0x60


def uu_line(chunk, length=None):
    out = bytearray([uu_char(len(chunk) if length is None else length)])
    padded = pad(chunk, 3)
    for i in range(0, len(padded), 3):
        v = int.from_bytes(padded[i:i + 3], "big")
        out += bytes(uu_char(v >> s & 63) for s in (18, 12, 6, 0))
    return bytes(out) + b"\n"


def uu_lines(data, widths=(45,)):
    out = []
    i = k = 0
    while i < len(data):
        w = widths[k % len(widths)]
        out.append(uu_line(data[i:i + w]))
        i += w
        k += 1
    return out


def b64_lines(data):
    s = base64.b64encode(data)
    return b"".join(s[i:i + 60] + b"\n" for i in range(0, len(s), 60))


@seed("uu.valid__mail-text-then-uu-part-and-base64-part")
def _():
    data = tar_basic(text(300))
    cut = 45 * 25
    return (b"From: user@example.com\nSubject: two parts\n\n"
            b"begin 644 part1.tar\n" + b"".join(uu_lines(data[:cut]))
            + b"`\nend\n\nbegin-base64 600 part2.tar\n"
            + b64_lines(data[cut:]) + b"====\n")


@seed("uu.boundary__line-lengths-1-to-63-crlf")
def _():
    lines = uu_lines(cpio_basic(), (1, 2, 3, 44, 45, 46, 62, 63))
    out = b"begin 000 a\n" + b"".join(lines) + b"`\nend\n"
    return out.replace(b"\n", b"\r\n")


@seed("uu.semantic__line-length-contradicts-characters")
def _():
    data = tar_basic()
    lines = uu_lines(data)
    # Extra characters after the announced length, then too few of them.
    lines[2] = lines[2][:-1] + b"!!!!\n"
    lines[14] = uu_line(data[14 * 45:14 * 45 + 30], 45)
    return b"begin 755 odd.tar\n" + b"".join(lines) + b"`\nend\n"


@seed("uu.malformed__illegal-characters-and-missing-end")
def _():
    lines = uu_lines(text(400))
    bad = bytearray(lines[5])
    bad[9:13] = b"\x7f\x01~z"
    lines[5] = bytes(bad)
    return (b"begin 644 bad.txt\n" + b"".join(lines)
            + b"`\nnot the end\nbegin 64x broken\n")


@seed("uu.truncated__base64-inside-quantum")
def _():
    out = b"begin-base64 644 cut.gz\n" + b64_lines(gz(tar_basic(text(600))))
    cut = len(out) * 2 // 3
    while out[cut - 1:cut] == b"\n" or (cut - 24) % 61 % 4 != 2:
        cut -= 1
    return out[:cut]


@seed("uu.oversized__base64-pax-size-max-int64")
def _():
    records = (pax_record(b"size", b"9223372036854775807")
               + pax_record(b"path", b"huge/file.bin"))
    data = (tar_file(b"PaxHeaders/file", records, typ=b"x")
            + tar_header(b"file.bin", 0) + text(512))
    return b"begin-base64 644 huge.tar\n" + b64_lines(data) + b"====\n"


# --------------------------------------------------------------------------
# rpm
# --------------------------------------------------------------------------

INT32, STRING, BIN, STRINGS = 4, 6, 7, 8


def rpm_lead(major=3, kind=0, name=b"sample-1.0-1"):
    return (b"\xed\xab\xee\xdb" + struct.pack(">BBHH", major, 0, kind, 1)
            + name.ljust(66, b"\0") + struct.pack(">HH", 1, 5) + b"\0" * 16)


def rpm_header(tags, region=None, nindex=None, hsize=None, magic_version=1,
               extra_store=b""):
    index, store = b"", b""
    for tag, typ, value in tags:
        count = 1
        if typ == INT32:
            store = pad(store, 4)
            data = b"".join(struct.pack(">I", v) for v in value)
            count = len(value)
        elif typ == STRING:
            data = value + b"\0"
        elif typ == STRINGS:
            data = b"".join(v + b"\0" for v in value)
            count = len(value)
        else:
            data = value
            count = len(value)
        index += struct.pack(">IIII", tag, typ, len(store), count)
        store += data
    n = len(tags)
    if region is not None:
        n += 1
        index = struct.pack(">IIII", region, BIN, len(store), 16) + index
        store += struct.pack(">IIiI", region, BIN, -16 * n, 16)
    store += extra_store
    return (b"\x8e\xad\xe8" + bytes([magic_version]) + b"\0" * 4
            + struct.pack(">II", n if nindex is None else nindex,
                          len(store) if hsize is None else hsize)
            + index + store)


def rpm_main_tags(compressor=b"gzip"):
    return [(1000, STRING, b"sample"), (1001, STRING, b"1.0"),
            (1002, STRING, b"1"), (1009, INT32, [20]),
            (1021, STRING, b"linux"), (1022, STRING, b"noarch"),
            (1117, STRINGS, [b"readme", b"link"]),
            (1124, STRING, b"cpio"), (1125, STRING, compressor),
            (1126, STRING, b"9")]


def rpm_signature(rest, payload_size, md5=None):
    tags = [(1000, INT32, [len(rest)]),
            (1004, BIN, hashlib.md5(rest).digest() if md5 is None else md5),
            (1007, INT32, [payload_size])]
    return pad(rpm_header(tags, region=62), 8)


@seed("rpm.valid__signature-regions-gzip-newc")
def _():
    data = cpio_basic()
    rest = rpm_header(rpm_main_tags(), region=63) + gz(data)
    return rpm_lead() + rpm_signature(rest, len(data)) + rest


@seed("rpm.boundary__source-v4-empty-signature-plain-cpio")
def _():
    return (rpm_lead(4, 1) + rpm_header([])
            + rpm_header([(1000, STRING, b"")]) + cpio_basic(crc=True))


@seed("rpm.semantic__xz-payload-tagged-gzip-short-store-bad-md5")
def _():
    data = cpio_basic()
    full = rpm_header(rpm_main_tags(b"gzip"), extra_store=b"\0" * 16)
    size = struct.unpack(">I", full[12:16])[0]
    # The announced store ends 16 zero bytes early; they look like padding.
    main = full[:12] + struct.pack(">I", size - 16) + full[16:]
    rest = main + xz_stream([xz_block(data)])
    return rpm_lead() + rpm_signature(rest, 1, b"\xaa" * 16) + rest


@seed("rpm.malformed__main-header-version-2")
def _():
    data = cpio_basic()
    rest = (rpm_header(rpm_main_tags(b"lzma"), magic_version=2)
            + lzma_alone(data))
    return rpm_lead() + rpm_signature(rest, len(data)) + rest


@seed("rpm.truncated__inside-main-header-index")
def _():
    data = cpio_basic()
    rest = rpm_header(rpm_main_tags(), region=63) + gz(data)
    return rpm_lead() + rpm_signature(rest, len(data)) + rest[:16 + 16 * 4 + 6]


@seed("rpm.oversized__main-header-counts-max-bzip2-payload")
def _():
    data = cpio_basic()
    rest = (rpm_header(rpm_main_tags(b"bzip2"), nindex=0xFFFFFFFF,
                       hsize=0xFFFFFFFF) + bz2.compress(data))
    return rpm_lead() + rpm_signature(rest, 0xFFFFFFFF) + rest


# --------------------------------------------------------------------------

def main():
    if len(sys.argv) != 2:
        print("usage: generate.py OUTPUT_DIRECTORY", file=sys.stderr)
        return 2
    written = 0
    for name, build in SEEDS:
        try:
            data = build()
            if len(data) >= 65536:
                raise ValueError("seed too large: %d bytes" % len(data))
            with open(os.path.join(sys.argv[1], name), "wb") as f:
                f.write(data)
            written += 1
        except Exception:
            print("failed: " + name, file=sys.stderr)
            traceback.print_exc()
    print("wrote %d of %d seeds" % (written, len(SEEDS)))
    return 0 if written else 1


if __name__ == "__main__":
    sys.exit(main())
```