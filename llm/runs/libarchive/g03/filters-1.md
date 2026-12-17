```python
#!/usr/bin/env python3
"""Generate seed files for fuzzing libarchive's read filters.

Usage: gen_seeds.py OUTPUT_DIRECTORY
"""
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
MTIME = 1700000000


def seed(name):
    def register(func):
        SEEDS.append((name, func))
        return func
    return register


# --------------------------------------------------------------------------
# Payload helpers
# --------------------------------------------------------------------------

WORDS = ("archive filter header block stream window table symbol length "
         "offset literal match index footer member volume entry reader").split()


def prose(n, state=1):
    """Deterministic compressible text of exactly n bytes."""
    out = bytearray()
    col = 0
    while len(out) < n:
        state = (state * 1103515245 + 12345) & 0x7FFFFFFF
        word = WORDS[(state >> 16) % len(WORDS)].encode()
        out += word
        col += len(word) + 1
        if col > 60:
            out += b"\n"
            col = 0
        else:
            out += b" "
    return bytes(out[:n])


def noise(n, tag=b"noise"):
    """Deterministic incompressible bytes."""
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(tag + struct.pack("<I", i)).digest()
        i += 1
    return out[:n]


def tar_header(name, size=0, typeflag=b"0", mode=0o644, link=b"",
               base256=False):
    h = bytearray(512)
    h[0:len(name)] = name
    h[100:108] = b"%07o\0" % mode
    h[108:116] = b"%07o\0" % 1000
    h[116:124] = b"%07o\0" % 1000
    if base256:
        h[124:136] = b"\x80" + size.to_bytes(11, "big")
    else:
        h[124:136] = b"%011o\0" % size
    h[136:148] = b"%011o\0" % MTIME
    h[148:156] = b" " * 8
    h[156:157] = typeflag
    h[157:157 + len(link)] = link
    h[257:265] = b"ustar\00000"
    h[265:269] = b"user"
    h[297:301] = b"user"
    h[329:337] = b"0000000\0"
    h[337:345] = b"0000000\0"
    h[148:156] = b"%06o\0 " % sum(h)
    return bytes(h)


def tar_file(name, data, **kw):
    return tar_header(name, len(data), **kw) + data + bytes(-len(data) % 512)


def tar_archive(*members):
    return b"".join(members) + bytes(1024)


def small_tar(name=b"hello.txt", data=b"hello from a tar member\n"):
    return tar_archive(tar_file(name, data))


def huge_tar():
    """A tar whose only member announces 1 TiB (base-256 size field)."""
    return tar_header(b"huge.bin", 1 << 40, base256=True) + prose(600)


def newc_entry(name, data=b"", mode=0o100644, ino=1, size=None, crc=False):
    fields = [ino, mode, 1, 1000, 1000, MTIME,
              len(data) if size is None else size,
              8, 1, 0, 0, len(name) + 1,
              (sum(data) & 0xFFFFFFFF) if crc else 0]
    out = b"070702" if crc else b"070701"
    out += b"".join(b"%08X" % f for f in fields)
    out += name + b"\0"
    out += bytes(-len(out) % 4)
    return out + data + bytes(-len(data) % 4)


def newc_archive(*entries):
    return b"".join(entries) + newc_entry(b"TRAILER!!!", mode=0, ino=0)


def small_newc(crc=False):
    return newc_archive(
        newc_entry(b"./usr", mode=0o40755, ino=1, crc=crc),
        newc_entry(b"./usr/readme", b"packaged file\n", ino=2, crc=crc),
        newc_entry(b"./usr/link", b"readme", mode=0o120777, ino=3, crc=crc))


def odc_entry(name, data=b"", mode=0o100644, ino=1):
    return (b"070707" + b"%06o" % 1 + b"%06o" % ino + b"%06o" % mode
            + b"%06o" % 1000 + b"%06o" % 1000 + b"%06o" % 1 + b"%06o" % 0
            + b"%011o" % MTIME + b"%06o" % (len(name) + 1)
            + b"%011o" % len(data) + name + b"\0" + data)


def odc_archive(*entries):
    return b"".join(entries) + odc_entry(b"TRAILER!!!", mode=0, ino=0)


# --------------------------------------------------------------------------
# gzip
# --------------------------------------------------------------------------

def raw_deflate(data):
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


def gz(data, extra=None, name=None, comment=None, hcrc=False, text=False,
       crc=None, isize=None, body=None, bad_hcrc=False):
    flags = (1 if text else 0) | (2 if hcrc else 0)
    flags |= 4 if extra is not None else 0
    flags |= 8 if name is not None else 0
    flags |= 16 if comment is not None else 0
    h = b"\x1f\x8b\x08" + bytes([flags]) + struct.pack("<I", MTIME) + b"\x02\x03"
    if extra is not None:
        h += struct.pack("<H", len(extra)) + extra
    if name is not None:
        h += name + b"\0"
    if comment is not None:
        h += comment + b"\0"
    if hcrc:
        value = zlib.crc32(h) & 0xFFFF
        h += struct.pack("<H", value ^ 0x5555 if bad_hcrc else value)
    if body is None:
        body = raw_deflate(data)
    if crc is None:
        crc = zlib.crc32(data)
    if isize is None:
        isize = len(data) & 0xFFFFFFFF
    return h + body + struct.pack("<II", crc, isize)


@seed("gzip.valid__all-header-fields-two-members")
def _():
    t = tar_archive(tar_file(b"a.txt", prose(700)),
                    tar_header(b"link", typeflag=b"2", link=b"a.txt"))
    return (gz(t[:800], extra=b"AP\x04\x00abcd", name=b"first.tar",
               comment=b"a comment", hcrc=True, text=True)
            + gz(t[800:], name=b"second.tar", hcrc=True))


@seed("gzip.boundary__nested-24-levels-empty-fields")
def _():
    d = small_tar()
    variants = [dict(extra=b""), dict(name=b""), dict(comment=b""),
                dict(extra=b"", name=b"", comment=b"", hcrc=True)]
    for i in range(24):
        d = gz(d, **variants[i % 4])
    return d


@seed("gzip.semantic__raw-named-bad-crc-isize-hcrc")
def _():
    d = b"plain bytes that are read through the raw format\n" * 3
    return gz(d, name=b"original-name.txt", hcrc=True, bad_hcrc=True,
              crc=zlib.crc32(d) ^ 0xFFFFFFFF, isize=len(d) + 7)


@seed("gzip.malformed__stored-block-nlen-mismatch")
def _():
    t = small_tar()
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    body = c.compress(t[:600]) + c.flush(zlib.Z_SYNC_FLUSH)
    rest = t[600:700]
    body += b"\x01" + struct.pack("<HH", len(rest), 0x1234) + rest
    return gz(t[:700], comment=b"broken stored block", body=body)


@seed("gzip.truncated__inside-dynamic-huffman-data")
def _():
    g = gz(tar_archive(tar_file(b"prose.txt", prose(3000))), extra=b"XX\0\0")
    return g[:len(g) * 2 // 3]


@seed("gzip.oversized__second-member-extra-65535")
def _():
    second = (b"\x1f\x8b\x08\x04" + bytes(4) + b"\x00\x03"
              + struct.pack("<H", 0xFFFF) + b"AB\xff\xffshort")
    return gz(small_tar(), isize=0xFFFFFFFF) + second


# --------------------------------------------------------------------------
# bzip2
# --------------------------------------------------------------------------

@seed("bzip2.valid__two-streams-levels-1-and-9-cpio")
def _():
    c = small_newc()
    return bz2.compress(c[:200], 1) + bz2.compress(c[200:], 9)


@seed("bzip2.boundary__empty-streams-around-data")
def _():
    return bz2.compress(b"", 9) + bz2.compress(small_tar(), 1) + bz2.compress(b"", 1)


@seed("bzip2.semantic__wrong-combined-crc")
def _():
    b = bytearray(bz2.compress(small_tar(b"crc.txt", prose(300)), 5))
    b[-3] ^= 0x10    # always inside the 32-bit combined CRC
    return bytes(b)


@seed("bzip2.malformed__origptr-out-of-range")
def _():
    b = bytearray(bz2.compress(prose(400), 2))
    # Byte 14 starts with the randomised bit, then the 24-bit origPtr.
    b[14] |= 0x7F
    b[15] = 0xFF
    b[16] = 0xFF
    return bytes(b)


@seed("bzip2.truncated__inside-second-block")
def _():
    unit = prose(1000)
    b = bz2.compress(tar_archive(tar_file(b"long.txt", unit * 150)), 1)
    bits = "".join(format(x, "08b") for x in b)
    magic = format(0x314159265359, "048b")
    first = bits.index(magic)
    second = bits.index(magic, first + 48)
    cut = (second + 48 + 32 + 25 + 300) // 8
    return b[:min(cut, len(b) - 12)]


@seed("bzip2.oversized__tar-member-announces-1tib")
def _():
    return bz2.compress(huge_tar(), 9)


# --------------------------------------------------------------------------
# compress (.Z)
# --------------------------------------------------------------------------

class Lzw:
    """LZW writer that tracks the code width the decoder will use."""

    def __init__(self, maxbits=16, block=True):
        self.head = bytes([0x1F, 0x9D, maxbits | (0x80 if block else 0)])
        self.maxbits = maxbits
        self.maxcode = 1 << maxbits
        self.block = block
        self.out = bytearray()
        self.acc = 0
        self.nbits = 0
        self.reset()

    def reset(self):
        self.bits = 9
        self.end = 511
        self.free = 257 if self.block else 256
        self.old = -1
        self.section = len(self.out)

    def _emit(self, code):
        self.acc |= code << self.nbits
        self.nbits += self.bits
        while self.nbits >= 8:
            self.out.append(self.acc & 0xFF)
            self.acc >>= 8
            self.nbits -= 8

    def _flush(self):
        if self.nbits:
            self.out.append(self.acc & 0xFF)
        self.acc = 0
        self.nbits = 0

    def put(self, code):
        self._emit(code)
        if self.old >= 0 and self.free < self.maxcode:
            self.free += 1
        self.old = code
        if self.free > self.end:
            self.bits += 1
            self.section = len(self.out) + (1 if self.nbits else 0)
            if self.bits == self.maxbits:
                self.end = self.maxcode
            else:
                self.end = (1 << self.bits) - 1

    def clear(self, pad=True):
        self._emit(256)
        self._flush()
        if pad:
            used = len(self.out) - self.section
            self.out += bytes(-used % self.bits)
        self.reset()

    def encode(self, data):
        """Encode data with a fresh dictionary (call at start or after clear)."""
        table = {bytes([i]): i for i in range(256)}
        nxt = self.free
        w = b""
        for value in data:
            wc = w + bytes([value])
            if wc in table:
                w = wc
                continue
            self.put(table[w])
            if nxt < self.maxcode:
                table[wc] = nxt
                nxt += 1
            w = bytes([value])
        if w:
            self.put(table[w])
        return self

    def finish(self):
        self._flush()
        return self.head + bytes(self.out)


@seed("compress.valid__16-bit-width-growth-and-clear")
def _():
    t = tar_archive(tar_file(b"noise.bin", noise(900)),
                    tar_file(b"text.txt", prose(300)))
    z = Lzw(16)
    z.encode(t[:1112])
    z.clear()
    z.encode(t[1112:])
    return z.finish()


@seed("compress.boundary__maxbits-9-table-full")
def _():
    t = tar_archive(tar_file(b"full.bin", noise(500, b"full")))
    return Lzw(9).encode(t).finish()


@seed("compress.semantic__code-beyond-dictionary")
def _():
    z = Lzw(14)
    z.encode(b"plain start of the data ")
    z.put(z.free + 40)
    for c in b"more literals":
        z.put(c)
    return z.finish()


@seed("compress.malformed__maxbits-31")
def _():
    b = bytearray(Lzw(16).encode(small_tar()).finish())
    b[2] = 0x80 | 31
    return bytes(b)


@seed("compress.truncated__in-padding-after-clear")
def _():
    t = tar_archive(tar_file(b"cut.bin", noise(900, b"cut")))
    z = Lzw(12)
    z.encode(t[:1001])
    z.clear(pad=False)
    return z.finish()


@seed("compress.oversized__cpio-4gib-entry-long-chains")
def _():
    c = newc_entry(b"big.bin", b"", size=0xFFFFFFFF) + bytes(40000)
    return Lzw(16, block=False).encode(c).finish()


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


def crc32le(b):
    return struct.pack("<I", zlib.crc32(b))


def lzma2_raw(data):
    return lzma.compress(data, format=lzma.FORMAT_RAW, filters=[
        {"id": lzma.FILTER_LZMA2, "dict_size": 65536}])


def xz_block(data, sizes=False, usize=None, dict_prop=8, filter_id=0x21):
    """Return (block bytes, unpadded size, uncompressed size)."""
    comp = lzma2_raw(data)
    flags = 0
    fields = b""
    if sizes:
        flags |= 0xC0
        fields += vli(len(comp))
        fields += vli(len(data) if usize is None else usize)
    fields += vli(filter_id) + vli(1) + bytes([dict_prop])
    length = 2 + len(fields)
    pad = -length % 4
    total = length + pad + 4
    head = bytes([total // 4 - 1, flags]) + fields + bytes(pad)
    head += crc32le(head)
    unpadded = len(head) + len(comp) + 4
    body = head + comp + bytes(-len(comp) % 4) + crc32le(data)
    return body, unpadded, len(data)


def xz_stream(blocks, records=None):
    flags = b"\x00\x01"    # CRC32 check
    out = b"\xfd7zXZ\x00" + flags + crc32le(flags)
    out += b"".join(b[0] for b in blocks)
    if records is None:
        records = [(b[1], b[2]) for b in blocks]
    index = b"\x00" + vli(len(records))
    for unpadded, usize in records:
        index += vli(unpadded) + vli(usize)
    index += bytes(-len(index) % 4)
    index += crc32le(index)
    tail = struct.pack("<I", len(index) // 4 - 1) + flags
    return out + index + crc32le(tail) + tail + b"YZ"


@seed("xz.valid__delta-sha256-padding-x86-crc32")
def _():
    t = tar_archive(tar_file(b"code.bin", b"\xe8\x10\x00\x00\x00\x90\x55" * 60))
    lz2 = {"id": lzma.FILTER_LZMA2, "dict_size": 65536}
    one = lzma.compress(t[:700], format=lzma.FORMAT_XZ, check=lzma.CHECK_SHA256,
                        filters=[{"id": lzma.FILTER_DELTA, "dist": 4}, lz2])
    two = lzma.compress(t[700:], format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32,
                        filters=[{"id": lzma.FILTER_X86}, lz2])
    return one + bytes(8) + two


@seed("xz.boundary__zero-blocks-then-lp4-pb4-min-dict")
def _():
    empty = lzma.compress(b"", format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64)
    data = lzma.compress(small_tar(), format=lzma.FORMAT_XZ,
                         check=lzma.CHECK_NONE,
                         filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 4096,
                                   "lc": 0, "lp": 4, "pb": 4}])
    return empty + data


@seed("xz.semantic__index-disagrees-with-block")
def _():
    b = xz_block(small_tar())
    return xz_stream([b], records=[(b[1], b[2] + 512)])


@seed("xz.malformed__unknown-filter-id")
def _():
    good = xz_block(small_newc())
    bad = xz_block(prose(200), filter_id=0x3F)
    return xz_stream([good, bad])


@seed("xz.truncated__second-block-with-sizes")
def _():
    t = tar_archive(tar_file(b"two-blocks.txt", prose(1500)))
    one = xz_block(t[:900], sizes=True)
    two = xz_block(t[900:], sizes=True)
    full = xz_stream([one, two])
    return full[:12 + len(one[0]) + len(two[0]) // 2]


@seed("xz.oversized__block-size-2-pow-62-dict-64mib")
def _():
    return xz_stream([xz_block(small_tar(), sizes=True, usize=1 << 62,
                               dict_prop=28)])


# --------------------------------------------------------------------------
# legacy .lzma
# --------------------------------------------------------------------------

def lzma_alone(data, lc=3, lp=0, pb=2, dict_size=65536, size=None,
               header_dict=None):
    b = bytearray(lzma.compress(data, format=lzma.FORMAT_ALONE, filters=[
        {"id": lzma.FILTER_LZMA1, "dict_size": dict_size,
         "lc": lc, "lp": lp, "pb": pb}]))
    b[1:5] = struct.pack("<I", dict_size if header_dict is None else header_dict)
    if size is not None:
        b[5:13] = struct.pack("<Q", size)
    return bytes(b)


@seed("lzma.valid__lc1-lp2-pb0-end-marker")
def _():
    t = tar_archive(tar_header(b"dir/", typeflag=b"5", mode=0o755),
                    tar_file(b"dir/file.txt", prose(400)))
    return lzma_alone(t, lc=1, lp=2, pb=0)


@seed("lzma.boundary__dict-3mib-smallest-odd-size")
def _():
    return lzma_alone(small_newc(), header_dict=0x00300000)


@seed("lzma.semantic__known-size-shorter-than-data")
def _():
    t = small_tar(b"short.txt", prose(600))
    return lzma_alone(t, size=len(t) - 1100)


@seed("lzma.malformed__range-coder-first-byte-nonzero")
def _():
    b = bytearray(lzma_alone(prose(300)))
    b[13] = 0xFF
    return bytes(b)


@seed("lzma.truncated__known-size-odc-cpio")
def _():
    c = odc_archive(odc_entry(b"one.txt", prose(900)),
                    odc_entry(b"two.txt", prose(500, 7), ino=2))
    b = lzma_alone(c, size=len(c))
    return b[:len(b) * 3 // 5]


@seed("lzma.oversized__size-128gib-dict-64mib")
def _():
    return lzma_alone(huge_tar(), size=1 << 37, header_dict=0x04000000)


# --------------------------------------------------------------------------
# lzip
# --------------------------------------------------------------------------

def lzip_member(data, version=1, dict_byte=16, dict_size=32768, crc=None,
                data_size=None, member_size=None, trailer=True):
    body = lzma_alone(data, dict_size=dict_size)[13:]
    out = b"LZIP" + bytes([version, dict_byte]) + body
    if not trailer:
        return out
    out += struct.pack("<I", zlib.crc32(data) if crc is None else crc)
    out += struct.pack("<Q", len(data) if data_size is None else data_size)
    if version >= 1:
        total = len(out) + 8
        out += struct.pack("<Q", total if member_size is None else member_size)
    return out


@seed("lzip.valid__two-members-fractional-dict")
def _():
    t = small_tar(b"multi.txt", prose(500))
    return (lzip_member(t[:700], dict_byte=(3 << 5) | 16)
            + lzip_member(t[700:], dict_byte=17))


@seed("lzip.boundary__empty-member-min-dict")
def _():
    return (lzip_member(b"", dict_byte=12, dict_size=4096)
            + lzip_member(small_newc(), dict_byte=12, dict_size=4096))


@seed("lzip.semantic__wrong-member-size")
def _():
    return lzip_member(small_tar(), member_size=99)


@seed("lzip.malformed__missing-trailer-between-members")
def _():
    t = small_tar()
    return lzip_member(t[:600], trailer=False) + lzip_member(t[600:])


@seed("lzip.truncated__version-0-inside-trailer")
def _():
    return lzip_member(small_newc(crc=True), version=0)[:-5]


@seed("lzip.oversized__trailer-sizes-max-dict-64mib")
def _():
    return lzip_member(huge_tar(), dict_byte=26,
                       data_size=0xFFFFFFFFFFFFFFFF,
                       member_size=0x7FFFFFFFFFFFFFFF)


# --------------------------------------------------------------------------
# lz4
# --------------------------------------------------------------------------

M32 = 0xFFFFFFFF
P1, P2, P3, P4, P5 = (2654435761, 2246822519, 3266489917, 668265263, 374761393)


def rotl(x, r):
    x &= M32
    return ((x << r) | (x >> (32 - r))) & M32


def xxh32(data, start=0):
    n = len(data)
    p = 0
    if n >= 16:
        v = [(start + P1 + P2) & M32, (start + P2) & M32, start,
             (start - P1) & M32]
        while p + 16 <= n:
            for i, lane in enumerate(struct.unpack_from("<4I", data, p)):
                v[i] = (rotl(v[i] + lane * P2, 13) * P1) & M32
            p += 16
        h = (rotl(v[0], 1) + rotl(v[1], 7) + rotl(v[2], 12)
             + rotl(v[3], 18)) & M32
    else:
        h = (start + P5) & M32
    h = (h + n) & M32
    while p + 4 <= n:
        lane = struct.unpack_from("<I", data, p)[0]
        h = (rotl(h + lane * P3, 17) * P4) & M32
        p += 4
    while p < n:
        h = (rotl(h + data[p] * P5, 11) * P1) & M32
        p += 1
    h ^= h >> 15
    h = (h * P2) & M32
    h ^= h >> 13
    h = (h * P3) & M32
    return h ^ (h >> 16)


def lz4_ext(n):
    n -= 15
    return b"\xff" * (n // 255) + bytes([n % 255])


def lz4_sequence(literals, match=0, offset=0):
    lit = len(literals)
    ml = match - 4 if match else 0
    out = bytes([(min(lit, 15) << 4) | min(ml, 15)])
    if lit >= 15:
        out += lz4_ext(lit)
    out += literals
    if match:
        out += struct.pack("<H", offset)
        if ml >= 15:
            out += lz4_ext(ml)
    return out


def lz4_block(data, prefix=b""):
    buf = prefix + data
    start = len(prefix)
    end = len(buf)
    table = {buf[i:i + 4]: i for i in range(max(0, start - 3))}
    out = bytearray()
    pos = anchor = start
    while pos <= end - 12:
        key = buf[pos:pos + 4]
        cand = table.get(key)
        table[key] = pos
        if cand is None or pos - cand > 65535:
            pos += 1
            continue
        m = 4
        while pos + m < end - 5 and buf[cand + m] == buf[pos + m]:
            m += 1
        out += lz4_sequence(buf[anchor:pos], m, pos - cand)
        pos += m
        anchor = pos
    out += lz4_sequence(buf[anchor:])
    return bytes(out)


def lz4_header(independent=True, block_sum=False, content_size=None,
               content_sum=False, bd=4):
    flg = 0x40 | (0x20 if independent else 0) | (0x10 if block_sum else 0)
    flg |= (0x08 if content_size is not None else 0)
    flg |= (0x04 if content_sum else 0)
    desc = bytes([flg, bd << 4])
    if content_size is not None:
        desc += struct.pack("<Q", content_size)
    return (struct.pack("<I", 0x184D2204) + desc
            + bytes([(xxh32(desc) >> 8) & 0xFF]))


def lz4_data_block(payload, stored=False, checksum=False):
    out = struct.pack("<I", len(payload) | (0x80000000 if stored else 0))
    out += payload
    if checksum:
        out += struct.pack("<I", xxh32(payload))
    return out


LZ4_END = bytes(4)


def lz4_legacy(*chunks):
    out = struct.pack("<I", 0x184C2102)
    for chunk in chunks:
        block = lz4_block(chunk)
        out += struct.pack("<I", len(block)) + block
    return out


@seed("lz4.valid__skippable-linked-checksums-then-legacy")
def _():
    t = tar_archive(tar_file(b"linked.txt", prose(1200)))
    a, b, c = t[:800], t[800:1800], t[1800:]
    out = struct.pack("<II", 0x184D2A53, 9) + b"skip this"
    out += lz4_header(independent=False, block_sum=True,
                      content_size=len(a + b), content_sum=True)
    out += lz4_data_block(lz4_block(a), checksum=True)
    out += lz4_data_block(lz4_block(b, prefix=a), checksum=True)
    out += LZ4_END + struct.pack("<I", xxh32(a + b))
    return out + lz4_legacy(c)


@seed("lz4.boundary__block-decodes-to-exactly-64kib")
def _():
    size = 65536 - 512 - 1024
    t = tar_archive(tar_file(b"exact.bin", (prose(256) * 256)[:size]))
    assert len(t) == 65536
    return lz4_header() + lz4_data_block(lz4_block(t)) + LZ4_END


@seed("lz4.semantic__stored-block-wrong-content-size-and-sum")
def _():
    c = small_newc()
    return (lz4_header(content_size=len(c) // 2, content_sum=True, bd=5)
            + lz4_data_block(c, stored=True) + LZ4_END
            + struct.pack("<I", xxh32(c) ^ 0xA5A5A5A5))


@seed("lz4.malformed__match-offset-before-block-start")
def _():
    good = lz4_block(prose(300))
    bad = (lz4_sequence(b"only sixteen byt", 20, 5000)
           + lz4_sequence(b"trailing literals"))
    return (lz4_header(bd=6) + lz4_data_block(good)
            + lz4_data_block(bad) + LZ4_END)


@seed("lz4.truncated__legacy-second-block")
def _():
    t = tar_archive(tar_file(b"legacy.txt", prose(1600)))
    first = lz4_legacy(t[:1000])
    full = lz4_legacy(t[:1000], t[1000:])
    return full[:len(first) + (len(full) - len(first)) // 2]


@seed("lz4.oversized__4mib-block-and-huge-content-size")
def _():
    t = small_tar()
    return (lz4_header(content_size=1 << 62, bd=7)
            + lz4_data_block(lz4_block(t))
            + struct.pack("<I", (4 << 20) - 1) + lz4_block(prose(200)))


# --------------------------------------------------------------------------
# uuencode / base64
# --------------------------------------------------------------------------

def uu_lines(data):
    return [binascii.b2a_uu(data[i:i + 45], backtick=True)
            for i in range(0, len(data), 45)]


def uu_wrap(lines, name=b"file.bin", mode=b"644"):
    return (b"begin " + mode + b" " + name + b"\n" + b"".join(lines)
            + b"`\nend\n")


def b64_wrap(data, name=b"file.bin", mode=b"644", eol=b"\n"):
    lines = [base64.b64encode(data[i:i + 45]) for i in range(0, len(data), 45)]
    return (b"begin-base64 " + mode + b" " + name + eol
            + b"".join(line + eol for line in lines) + b"====" + eol)


@seed("uu.valid__mail-text-before-base64-gzip-tar")
def _():
    mail = (b"From: user@example.com\nSubject: an archive\n\n"
            b"The file is attached below.\n\n")
    return mail + b64_wrap(gz(small_tar()), name=b"hello.tar.gz", mode=b"600")


@seed("uu.boundary__full-45-byte-lines-then-1-byte")
def _():
    return uu_wrap(uu_lines(prose(45 * 4 + 1)), name=b"raw.txt", mode=b"777")


@seed("uu.semantic__line-length-larger-than-line")
def _():
    lines = uu_lines(small_tar())
    lines[3] = b"M" + lines[3][1:33] + b"\n"
    return uu_wrap(lines, name=b"short-line.tar")


@seed("uu.malformed__illegal-character-in-line")
def _():
    lines = uu_lines(small_newc())
    broken = bytearray(lines[4])
    broken[10:13] = b"~{~"
    lines[4] = bytes(broken)
    return uu_wrap(lines, name=b"illegal.cpio")


@seed("uu.truncated__base64-crlf-mid-line")
def _():
    b = b64_wrap(tar_archive(tar_file(b"crlf.txt", prose(500))),
                 name=b"crlf.tar", eol=b"\r\n")
    return b[:1003]


@seed("uu.oversized__63-byte-line-and-1tib-tar-member")
def _():
    lines = uu_lines(huge_tar())
    lines.append(b"_" + b"86)C\n")    # announces 63 bytes, carries 3
    return uu_wrap(lines, name=b"huge.tar")


# --------------------------------------------------------------------------
# rpm
# --------------------------------------------------------------------------

def rpm_lead(major=3, kind=0, name=b"sample-1.0-1"):
    lead = (b"\xed\xab\xee\xdb" + bytes([major, 0])
            + struct.pack(">HH", kind, 1) + name.ljust(66, b"\0")
            + struct.pack(">HH", 1, 5) + bytes(16))
    assert len(lead) == 96
    return lead


def rpm_header(tags, nindex=None, hsize=None):
    """tags: (tag, type, count, data); type 4 INT32, 6 STRING, 7 BIN."""
    index = b""
    store = b""
    for tag, kind, count, data in tags:
        if kind == 4:
            store += bytes(-len(store) % 4)
        index += struct.pack(">IIII", tag, kind, len(store), count)
        store += data
    return (b"\x8e\xad\xe8\x01" + bytes(4)
            + struct.pack(">II", len(tags) if nindex is None else nindex,
                          len(store) if hsize is None else hsize)
            + index + store)


def rpm_main_tags(compressor):
    def s(tag, text):
        return (tag, 6, 1, text + b"\0")
    return [s(1000, b"sample"), s(1001, b"1.0"), s(1002, b"1"),
            (1009, 4, 1, struct.pack(">I", 20)), s(1021, b"linux"),
            s(1022, b"x86_64"), s(1124, b"cpio"), s(1125, compressor),
            s(1126, b"9")]


def rpm_signature(main, payload):
    blob = main + payload
    sig = rpm_header([
        (269, 6, 1, hashlib.sha1(main).hexdigest().encode() + b"\0"),
        (1000, 4, 1, struct.pack(">I", len(blob))),
        (1004, 7, 16, hashlib.md5(blob).digest())])
    return sig + bytes(-len(sig) % 8)


@seed("rpm.valid__signed-binary-gzip-cpio")
def _():
    payload = gz(small_newc())
    main = rpm_header(rpm_main_tags(b"gzip"))
    return rpm_lead() + rpm_signature(main, payload) + main + payload


@seed("rpm.boundary__empty-signature-header-xz-payload")
def _():
    payload = lzma.compress(small_newc(), format=lzma.FORMAT_XZ,
                            check=lzma.CHECK_CRC32,
                            filters=[{"id": lzma.FILTER_LZMA2,
                                      "dict_size": 65536}])
    return (rpm_lead(major=4) + rpm_header([])
            + rpm_header(rpm_main_tags(b"xz")) + payload)


@seed("rpm.semantic__source-header-store-size-too-small")
def _():
    payload = bz2.compress(small_newc())
    tags = rpm_main_tags(b"bzip2")
    good = rpm_header(tags)
    size = struct.unpack(">I", good[12:16])[0]
    main = rpm_header(tags, hsize=size - 8)
    return (rpm_lead(kind=1) + rpm_signature(main, payload) + main + payload)


@seed("rpm.malformed__signature-header-bad-magic")
def _():
    payload = small_newc(crc=True)
    main = rpm_header(rpm_main_tags(b"none"))
    sig = bytearray(rpm_signature(main, payload))
    sig[2:4] = b"\xe9\x02"
    return rpm_lead() + bytes(sig) + main + payload


@seed("rpm.truncated__inside-main-header-store")
def _():
    payload = lzma_alone(small_newc())
    main = rpm_header(rpm_main_tags(b"lzma"))
    start = rpm_lead() + rpm_signature(main, payload)
    return start + main[:len(main) - 20]


@seed("rpm.oversized__main-header-counts-near-maximum")
def _():
    payload = small_newc()
    main = rpm_header(rpm_main_tags(b"none"), nindex=0x0FFFFFFF,
                      hsize=0xFFFFFFFF)
    return rpm_lead() + rpm_signature(main, payload) + main + payload


# --------------------------------------------------------------------------

def main():
    if len(sys.argv) != 2:
        print("usage: gen_seeds.py OUTPUT_DIRECTORY", file=sys.stderr)
        return 2
    outdir = sys.argv[1]
    written = 0
    for name, func in SEEDS:
        try:
            data = func()
            if len(data) >= 65536:
                raise ValueError("seed is too large: %d bytes" % len(data))
            with open(os.path.join(outdir, name), "wb") as f:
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