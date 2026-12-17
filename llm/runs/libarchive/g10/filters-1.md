```python
#!/usr/bin/env python3
"""Generate seed files for fuzzing libarchive's read filters.

Usage: gen_seeds.py OUTPUT_DIRECTORY
"""
import base64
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
# Payload helpers
# --------------------------------------------------------------------------

def crc32(data):
    return zlib.crc32(data) & 0xFFFFFFFF


def le32(n):
    return struct.pack("<I", n & 0xFFFFFFFF)


def le64(n):
    return struct.pack("<Q", n & 0xFFFFFFFFFFFFFFFF)


def noise(n, state=12345):
    out = bytearray()
    for _ in range(n):
        state = (state * 1103515245 + 12345) & 0x7FFFFFFF
        out.append((state >> 16) & 0xFF)
    return bytes(out)


def text(n):
    words = [b"archive", b"entry", b"filter", b"header", b"block", b"stream",
             b"window", b"table", b"code", b"length", b"offset", b"check"]
    out = bytearray()
    for i, r in enumerate(noise(n)):
        if len(out) >= n:
            break
        out += words[r % len(words)]
        out += b"\n" if i % 9 == 8 else b" "
    return bytes(out[:n])


def tar_entry(name, data=b"", typeflag=b"0", size=None, link=b""):
    real = len(data) if size is None else size
    if real < 8 ** 11:
        size_field = b"%011o\0" % real
    else:
        size_field = b"\x80" + real.to_bytes(11, "big")
    h = bytearray()
    h += name.ljust(100, b"\0")
    h += b"0000644\0" + b"0001750\0" + b"0001750\0"
    h += size_field
    h += b"%011o\0" % 1700000000
    h += b" " * 8
    h += typeflag
    h += link.ljust(100, b"\0")
    h += b"ustar\0" + b"00"
    h += b"user".ljust(32, b"\0") + b"user".ljust(32, b"\0")
    h += b"0000000\0" + b"0000000\0"
    h = h.ljust(512, b"\0")
    h[148:156] = b"%06o\0 " % sum(h)
    return bytes(h) + data + b"\0" * (-len(data) % 512)


TAR_END = b"\0" * 1024


def small_tar():
    return (tar_entry(b"dir/", typeflag=b"5")
            + tar_entry(b"dir/a.txt", b"hello from a tar entry\n")
            + tar_entry(b"dir/link", typeflag=b"2", link=b"a.txt")
            + TAR_END)


def text_tar(n):
    return tar_entry(b"text.txt", text(n)) + TAR_END


def cpio_entry(name, data=b"", mode=0o100644, ino=1, size=None, nlink=1):
    fields = [ino, mode, 1000, 1000, nlink, 1700000000,
              len(data) if size is None else size, 8, 1, 0, 0,
              len(name) + 1, 0]
    out = b"070701" + b"".join(b"%08x" % f for f in fields) + name + b"\0"
    out += b"\0" * (-len(out) % 4)
    out += data
    return out + b"\0" * (-len(data) % 4)


def small_cpio():
    return (cpio_entry(b"./usr", mode=0o040755, ino=1, nlink=2)
            + cpio_entry(b"./usr/tool", b"#!/bin/sh\necho ok\n", 0o100755, 2)
            + cpio_entry(b"./usr/alias", b"tool", 0o120777, 3)
            + cpio_entry(b"TRAILER!!!", mode=0, ino=0))


# --------------------------------------------------------------------------
# gzip
# --------------------------------------------------------------------------

def raw_deflate(data, level=9, strategy=zlib.Z_DEFAULT_STRATEGY):
    c = zlib.compressobj(level, zlib.DEFLATED, -15, 8, strategy)
    return c.compress(data) + c.flush()


def gz_member(data, extra=None, name=None, comment=None, hcrc=False,
              body=None, crc=None, isize=None, hcrc_xor=0, xlen=None,
              flag_or=0):
    flags = flag_or
    flags |= 2 if hcrc else 0
    flags |= 4 if extra is not None else 0
    flags |= 8 if name is not None else 0
    flags |= 16 if comment is not None else 0
    h = b"\x1f\x8b\x08" + bytes([flags]) + le32(1700000000) + b"\x02\x03"
    if extra is not None:
        h += struct.pack("<H", len(extra) if xlen is None else xlen) + extra
    if name is not None:
        h += name + b"\0"
    if comment is not None:
        h += comment + b"\0"
    if hcrc:
        h += struct.pack("<H", (crc32(h) & 0xFFFF) ^ hcrc_xor)
    if body is None:
        body = raw_deflate(data)
    return (h + body + le32(crc32(data) if crc is None else crc)
            + le32(len(data) if isize is None else isize))


@seed("gzip.valid__all-optional-fields-two-members")
def _():
    t = small_tar()
    extra = b"AP" + struct.pack("<H", 4) + b"\x01\x02\x03\x04"
    return (gz_member(t[:700], extra, b"small.tar", b"a comment", True)
            + gz_member(t[700:], body=raw_deflate(
                t[700:], strategy=zlib.Z_FIXED)))


@seed("gzip.boundary__zero-length-fields-and-empty-stored-block")
def _():
    empty = gz_member(b"", b"", b"", b"", True,
                      body=b"\x01\x00\x00\xff\xff")
    return empty + gz_member(small_cpio())


@seed("gzip.semantic__wrong-crc-isize-and-header-crc")
def _():
    t = small_tar()
    return (gz_member(t[:1024], name=b"x", hcrc=True, hcrc_xor=0x5555,
                      crc=0xDEADBEEF, isize=7)
            + gz_member(t[1024:], crc=0, isize=0xFFFFFFFF))


@seed("gzip.malformed__second-member-reserved-block-type")
def _():
    t = small_tar()
    d = t[1024:1100]
    stored = (b"\x00" + struct.pack("<HH", len(d), len(d) ^ 0xFFFF) + d)
    return (gz_member(t[:1024])
            + gz_member(d, body=stored + b"\x07\x00\x00\x00"))


@seed("gzip.truncated__second-member-inside-file-name")
def _():
    t = small_tar()
    second = gz_member(t[1024:], b"EX\x02\x00ab", b"a-long-file-name.tar")
    return gz_member(t[:1024]) + second[:26]


@seed("gzip.oversized__extra-length-65535-and-huge-tar-entry")
def _():
    t = tar_entry(b"huge.bin", b"only a few bytes", size=1 << 40)
    return (gz_member(t)
            + gz_member(b"tail", extra=b"XX\xff\xff1234", xlen=0xFFFF))


# --------------------------------------------------------------------------
# bzip2
# --------------------------------------------------------------------------

BZ_EOS = 0x177245385090


def bz_bad_combined_crc(stream):
    n = int.from_bytes(stream, "big")
    for pad in range(8):
        if (n >> (pad + 32)) & ((1 << 48) - 1) == BZ_EOS:
            n ^= 0xDEADBEEF << pad
            return n.to_bytes(len(stream), "big")
    raise ValueError("end-of-stream marker not found")


@seed("bzip2.valid__concatenated-levels-with-randomised-block")
def _():
    t = small_tar()
    # The first de-randomisation flip is after 617 bytes, so the obsolete
    # "randomised" bit may be set on a shorter block without changing it.
    second = bytearray(bz2.compress(t[512:1024], 1))
    second[14] |= 0x80
    return bz2.compress(t[:512], 9) + bytes(second) + bz2.compress(t[1024:], 5)


@seed("bzip2.boundary__empty-stream-then-run-length-limits")
def _():
    runs = b"".join(bytes([65 + i]) * n for i, n in
                    enumerate((1, 3, 4, 5, 254, 255, 256, 258, 259, 260)))
    return (bz2.compress(b"", 9)
            + bz2.compress(tar_entry(b"runs", runs) + TAR_END, 1))


@seed("bzip2.semantic__wrong-combined-crc")
def _():
    t = small_tar()
    return (bz_bad_combined_crc(bz2.compress(t[:1024], 3))
            + bz2.compress(t[1024:], 3))


@seed("bzip2.malformed__second-stream-origin-pointer-out-of-range")
def _():
    t = small_tar()
    bad = bytearray(bz2.compress(t[1024:], 1))
    bad[14] |= 0x7F
    bad[15] = 0xFF
    bad[16] = 0xFF
    bad[17] |= 0x80
    return bz2.compress(t[:1024], 1) + bytes(bad)


@seed("bzip2.truncated__inside-huffman-data")
def _():
    s = bz2.compress(text_tar(3000), 9)
    return s[:len(s) * 2 // 3]


@seed("bzip2.oversized__high-ratio-block-in-huge-tar-entry")
def _():
    return bz2.compress(
        tar_entry(b"zeros", b"\0" * (1 << 20), size=1 << 36), 9)


# --------------------------------------------------------------------------
# compress (.Z)
# --------------------------------------------------------------------------

def lzw(data, maxbits=16, block=True, clear_at=(), bad_tail=False):
    """LZW encoder whose code widths follow libarchive's decoder."""
    maxcode = 1 << maxbits
    base = 257 if block else 256
    out = bytearray()
    acc = nacc = 0
    bits, section_end, section_start = 9, 511, 0
    dec_free, first = base, True
    table = {bytes([i]): i for i in range(256)}
    nxt = base

    def put(code):
        nonlocal acc, nacc
        acc |= code << nacc
        nacc += bits
        while nacc >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            nacc -= 8

    def flush():
        nonlocal acc, nacc
        if nacc:
            out.append(acc & 0xFF)
        acc = nacc = 0

    def emit(code):
        nonlocal bits, section_end, section_start, dec_free, first
        put(code)
        if first:
            first = False
        elif dec_free < maxcode:
            dec_free += 1
        if dec_free > section_end:
            bits += 1
            section_start = len(out)
            section_end = maxcode if bits == maxbits else (1 << bits) - 1

    clears = set(clear_at)
    w = b""
    for pos in range(len(data)):
        if pos in clears and w:
            emit(table[w])
            put(256)
            flush()
            while (len(out) - section_start) % bits:
                out.append(0)
            bits, section_end, section_start = 9, 511, len(out)
            dec_free, first = base, True
            table = {bytes([i]): i for i in range(256)}
            nxt = base
            w = b""
        wc = w + data[pos:pos + 1]
        if wc in table:
            w = wc
            continue
        emit(table[w])
        if nxt < maxcode:
            table[wc] = nxt
            nxt += 1
        w = data[pos:pos + 1]
    if w:
        emit(table[w])
    if bad_tail:
        put((1 << bits) - 1)
        put(0)
    flush()
    return (b"\x1f\x9d" + bytes([maxbits | (0x80 if block else 0)])
            + bytes(out))


@seed("compress.valid__16-bit-with-clear-codes")
def _():
    return lzw(text_tar(4000), 16, True, (700, 3500))


@seed("compress.boundary__10-bit-code-table-full")
def _():
    return lzw(tar_entry(b"noise", noise(1500)) + TAR_END, 10)


@seed("compress.semantic__block-mode-flag-cleared")
def _():
    s = bytearray(lzw(small_tar(), 14, True, (600,)))
    s[2] &= 0x7F
    return bytes(s)


@seed("compress.malformed__code-beyond-next-free-entry")
def _():
    return lzw(small_tar()[:1024], 12, bad_tail=True)


@seed("compress.truncated__inside-a-12-bit-code")
def _():
    s = lzw(tar_entry(b"noise", noise(2500, 99)) + TAR_END, 13)
    return s[:2402]


@seed("compress.oversized__self-referencing-codes-in-huge-entry")
def _():
    return lzw(tar_entry(b"zeros", b"\0" * 300000, size=1 << 33), 16)


# --------------------------------------------------------------------------
# xz
# --------------------------------------------------------------------------

CHECK_SIZE = {0: 0, 1: 4, 10: 32}


def vli(n):
    out = bytearray()
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def xz_check(data, check):
    if check == 1:
        return le32(crc32(data))
    if check == 10:
        return hashlib.sha256(data).digest()
    return b""


def xz_block(data, check, prefilter=None, csize=None, usize=None,
             bad_filter_id=None):
    """Return (block bytes, unpadded size, uncompressed size)."""
    chain = [{"id": lzma.FILTER_LZMA2, "dict_size": 65536}]
    flags = []
    if prefilter == "x86":
        chain.insert(0, {"id": lzma.FILTER_X86})
        flags.append(vli(4) + vli(0))
    elif prefilter == "delta":
        chain.insert(0, {"id": lzma.FILTER_DELTA, "dist": 4})
        flags.append(vli(3) + vli(1) + b"\x03")
    flags.append(vli(0x21) + vli(1) + b"\x08")      # 64 KiB dictionary
    if bad_filter_id is not None:
        flags[0] = vli(bad_filter_id) + vli(0)
    payload = lzma.compress(data, format=lzma.FORMAT_RAW, filters=chain)
    body = bytes([0xC0 | (len(flags) - 1)])
    body += vli(len(payload) if csize is None else csize)
    body += vli(len(data) if usize is None else usize)
    body += b"".join(flags)
    body += b"\0" * (-(len(body) + 1) % 4)
    total = 1 + len(body) + 4
    header = bytes([total // 4 - 1]) + body
    header += le32(crc32(header))
    unpadded = len(header) + len(payload) + CHECK_SIZE[check]
    block = (header + payload + b"\0" * (-len(payload) % 4)
             + xz_check(data, check))
    return block, unpadded, len(data)


def xz_stream(blocks, check, records=None):
    flags = bytes([0, check])
    if records is None:
        records = [(b[1], b[2]) for b in blocks]
    index = b"\0" + vli(len(records))
    for unpadded, size in records:
        index += vli(unpadded) + vli(size)
    index += b"\0" * (-len(index) % 4)
    index += le32(crc32(index))
    tail = le32(len(index) // 4 - 1) + flags
    return (b"\xfd7zXZ\0" + flags + le32(crc32(flags))
            + b"".join(b[0] for b in blocks) + index
            + le32(crc32(tail)) + tail + b"YZ")


@seed("xz.valid__multi-block-bcj-delta-sha256-padding-second-stream")
def _():
    t = small_tar()
    first = xz_stream([xz_block(t[:600], 10, "x86"),
                       xz_block(t[600:1200], 10, "delta")], 10)
    second = lzma.compress(t[1200:], format=lzma.FORMAT_XZ,
                           check=lzma.CHECK_CRC64)
    return first + b"\0" * 8 + second


@seed("xz.boundary__no-blocks-then-delta-256-min-dictionary")
def _():
    filters = [{"id": lzma.FILTER_DELTA, "dist": 256},
               {"id": lzma.FILTER_LZMA2, "dict_size": 4096,
                "lc": 0, "lp": 4, "pb": 4}]
    return xz_stream([], 1) + lzma.compress(
        text_tar(6000), format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32,
        filters=filters)


@seed("xz.semantic__index-disagrees-with-blocks")
def _():
    t = small_tar()
    blocks = [xz_block(t[:1000], 1), xz_block(t[1000:], 1)]
    records = [(blocks[0][1], blocks[0][2] + 1),
               (blocks[1][1] + 4, blocks[1][2])]
    return xz_stream(blocks, 1, records)


@seed("xz.malformed__second-block-unknown-filter-id")
def _():
    t = small_tar()
    return xz_stream([xz_block(t[:1024], 0),
                      xz_block(t[1024:], 0, "x86", bad_filter_id=0x7F)], 0)


@seed("xz.truncated__inside-second-block-header")
def _():
    t = small_tar()
    blocks = [xz_block(t[:1024], 1), xz_block(t[1024:], 1, "delta")]
    return xz_stream(blocks, 1)[:12 + len(blocks[0][0]) + 5]


@seed("xz.oversized__block-header-announces-huge-sizes")
def _():
    t = small_tar()
    return xz_stream([xz_block(t, 1, csize=1 << 40, usize=1 << 62)], 1,
                     [(1 << 40, 1 << 62)])


# --------------------------------------------------------------------------
# legacy .lzma
# --------------------------------------------------------------------------

def lzma1_raw(data, dict_size=65536, lc=3, lp=0, pb=2):
    return lzma.compress(data, format=lzma.FORMAT_RAW, filters=[
        {"id": lzma.FILTER_LZMA1, "dict_size": dict_size,
         "lc": lc, "lp": lp, "pb": pb}])


def lzma_alone(data, dict_size=65536, lc=3, lp=0, pb=2, size=None):
    """size=None writes the 'unknown size' marker."""
    return (bytes([(pb * 5 + lp) * 9 + lc]) + le32(dict_size)
            + (b"\xff" * 8 if size is None else le64(size))
            + lzma1_raw(data, dict_size, lc, lp, pb))


@seed("lzma.valid__known-size-unusual-properties")
def _():
    c = small_cpio()
    return lzma_alone(c, 1 << 16, lc=1, lp=2, pb=0, size=len(c))


@seed("lzma.boundary__min-dictionary-max-lp-pb-window-wrap")
def _():
    return lzma_alone(text_tar(9000), 4096, lc=0, lp=4, pb=4)


@seed("lzma.semantic__declared-size-half-of-data")
def _():
    t = small_tar()
    return lzma_alone(t, 1 << 20, size=len(t) // 2)


@seed("lzma.malformed__corrupt-range-coder-data")
def _():
    s = bytearray(lzma_alone(text_tar(3000), 1 << 23))
    at = len(s) * 2 // 3
    for i in range(at, at + 8):
        s[i] ^= 0xA5
    return bytes(s)


@seed("lzma.truncated__unknown-size-without-end-marker")
def _():
    # 3 MiB dictionary: accepted only together with the unknown-size marker.
    s = lzma_alone(text_tar(2500), 0x00300000)
    return s[:len(s) // 2]


@seed("lzma.oversized__declares-one-tebibyte")
def _():
    return lzma_alone(tar_entry(b"big", b"short", size=1 << 39),
                      1 << 23, size=1 << 40)


# --------------------------------------------------------------------------
# lzip
# --------------------------------------------------------------------------

def lzip_member(data, version=1, dict_code=16, crc=None, dsize=None,
                msize=None):
    dict_size = 1 << (dict_code & 0x1F)
    dict_size -= (dict_size // 16) * (dict_code >> 5)
    body = lzma1_raw(data, max(4096, min(dict_size, 1 << 20)))
    out = b"LZIP" + bytes([version, dict_code]) + body
    out += le32(crc32(data) if crc is None else crc)
    out += le64(len(data) if dsize is None else dsize)
    if version == 1:
        out += le64(len(out) + 8 if msize is None else msize)
    return out


@seed("lzip.valid__version-1-fractional-dictionary-then-version-0")
def _():
    t = small_tar()
    return (lzip_member(t[:900], 1, 16 | (3 << 5))
            + lzip_member(t[900:], 0, 16))


@seed("lzip.boundary__empty-member-then-4k-dictionary")
def _():
    return (lzip_member(b"", 1, 12)
            + lzip_member(text_tar(6000), 1, 12))


@seed("lzip.semantic__wrong-crc-and-member-size")
def _():
    t = small_tar()
    return (lzip_member(t[:1024], crc=0x12345678, msize=36)
            + lzip_member(t[1024:], dsize=1))


@seed("lzip.malformed__second-member-dictionary-code-too-small")
def _():
    t = small_tar()
    second = bytearray(lzip_member(t[1024:]))
    second[5] = 11
    return lzip_member(t[:1024]) + bytes(second)


@seed("lzip.truncated__inside-member-trailer")
def _():
    return lzip_member(small_cpio())[:-13]


@seed("lzip.oversized__64m-dictionary-and-huge-trailer-sizes")
def _():
    return lzip_member(small_tar(), 1, 26, dsize=1 << 50, msize=1 << 51)


# --------------------------------------------------------------------------
# lz4
# --------------------------------------------------------------------------

def xxh32(data, seed_value=0):
    p1, p2, p3, p4, p5 = (2654435761, 2246822519, 3266489917,
                          668265263, 374761393)
    mask = 0xFFFFFFFF

    def rotl(x, r):
        x &= mask
        return ((x << r) | (x >> (32 - r))) & mask

    n, i = len(data), 0
    if n >= 16:
        v = [(seed_value + p1 + p2) & mask, (seed_value + p2) & mask,
             seed_value & mask, (seed_value - p1) & mask]
        while i + 16 <= n:
            for k, lane in enumerate(struct.unpack_from("<4I", data, i)):
                v[k] = (rotl(v[k] + lane * p2, 13) * p1) & mask
            i += 16
        h = (rotl(v[0], 1) + rotl(v[1], 7) + rotl(v[2], 12)
             + rotl(v[3], 18)) & mask
    else:
        h = (seed_value + p5) & mask
    h = (h + n) & mask
    while i + 4 <= n:
        lane = struct.unpack_from("<I", data, i)[0]
        h = (rotl(h + lane * p3, 17) * p4) & mask
        i += 4
    while i < n:
        h = (rotl(h + data[i] * p5, 11) * p1) & mask
        i += 1
    h = ((h ^ (h >> 15)) * p2) & mask
    h = ((h ^ (h >> 13)) * p3) & mask
    return h ^ (h >> 16)


def lz4_seq(literals, offset=None, match=4):
    def ext(n):
        if n < 15:
            return b""
        n -= 15
        return b"\xff" * (n // 255) + bytes([n % 255])

    ll = len(literals)
    ml = match - 4 if offset is not None else 0
    out = bytes([(min(ll, 15) << 4) | min(ml, 15)]) + ext(ll) + literals
    if offset is not None:
        out += struct.pack("<H", offset) + ext(ml)
    return out


def lz4_block(data, start=0):
    """Compress data[start:], using data[:start] as history."""
    end = len(data)
    table = {data[j:j + 4]: j for j in range(max(0, start - 65535), start)}
    out = bytearray()
    i = anchor = start
    while i < end - 12:
        key = data[i:i + 4]
        cand = table.get(key)
        table[key] = i
        if cand is not None and i - cand <= 65535:
            m = 4
            while i + m < end - 5 and data[cand + m] == data[i + m]:
                m += 1
            out += lz4_seq(data[anchor:i], i - cand, m)
            i += m
            anchor = i
        else:
            i += 1
    out += lz4_seq(data[anchor:end])
    return bytes(out)


def lz4_frame(data, cuts=(), bd=4, linked=False, block_check=False,
              content_size=None, content_check=True, stored=(),
              check_xor=0, replace=None):
    flg = 0x40
    flg |= 0 if linked else 0x20
    flg |= 0x10 if block_check else 0
    flg |= 0x08 if content_size is not None else 0
    flg |= 0x04 if content_check else 0
    desc = bytes([flg, bd << 4])
    if content_size is not None:
        desc += le64(content_size)
    out = le32(0x184D2204) + desc + bytes([(xxh32(desc) >> 8) & 0xFF])
    points = [0, *cuts, len(data)]
    for n, (a, b) in enumerate(zip(points, points[1:])):
        if replace and n in replace:
            block, size_flag = replace[n], 0
        elif n in stored:
            block, size_flag = data[a:b], 0x80000000
        elif linked:
            block, size_flag = lz4_block(data[:b], a), 0
        else:
            block, size_flag = lz4_block(data[a:b]), 0
        out += le32(len(block) | size_flag) + block
        if block_check:
            out += le32(xxh32(block) ^ check_xor)
    out += le32(0)
    if content_check:
        out += le32(xxh32(data) ^ check_xor)
    return out


def lz4_legacy(chunks):
    out = le32(0x184C2102)
    for chunk in chunks:
        block = lz4_block(chunk)
        out += le32(len(block)) + block
    return out


@seed("lz4.valid__linked-blocks-checksums-skippable-then-legacy")
def _():
    t = text_tar(2500)
    head = t[:2000]
    skippable = le32(0x184D2A53) + le32(9) + b"skip this"
    return (lz4_frame(head, (600, 1300), linked=True, block_check=True,
                      content_size=len(head), stored=(1,))
            + skippable + lz4_legacy([t[2000:]]))


@seed("lz4.boundary__block-of-exactly-64k-then-one-byte")
def _():
    t = tar_entry(b"zeros", b"\0" * 66000) + TAR_END
    return lz4_frame(t, (65536, 65537), bd=4, stored=(1,))


@seed("lz4.semantic__wrong-block-content-checksums-and-size")
def _():
    return lz4_frame(small_tar(), (1024,), bd=5, block_check=True,
                     content_size=3, check_xor=0xFFFFFFFF)


@seed("lz4.malformed__match-offset-before-window-start")
def _():
    t = small_tar()
    bad = lz4_seq(b"abcd", 0xFFFF, 40) + lz4_seq(b"tail!")
    return lz4_frame(t, (1024,), bd=6, replace={1: bad})


@seed("lz4.truncated__legacy-second-block-cut")
def _():
    t = text_tar(2500)
    s = lz4_legacy([t[:1200], t[1200:]])
    first = struct.unpack_from("<I", s, 4)[0]
    return s[:8 + first + 4 + 150]


@seed("lz4.oversized__huge-content-size-and-skippable-frame")
def _():
    return (lz4_frame(small_tar(), bd=7, content_size=1 << 62)
            + le32(0x184D2A5F) + le32(0xFFFFFFF0) + b"short")


# --------------------------------------------------------------------------
# uuencode
# --------------------------------------------------------------------------

def uu_line(data, declared=None):
    n = len(data) if declared is None else declared

    def enc(v):
        return 0x60 if v == 0 else 0x20 + v

    out = bytearray([enc(n)])
    padded = data + b"\0" * (-len(data) % 3)
    for i in range(0, len(padded), 3):
        v = int.from_bytes(padded[i:i + 3], "big")
        out += bytes(enc((v >> s) & 0x3F) for s in (18, 12, 6, 0))
    return bytes(out) + b"\n"


def uu_body(data, width=45):
    return b"".join(uu_line(data[i:i + width])
                    for i in range(0, len(data), width))


def uu_file(data, name=b"file.bin"):
    return b"begin 644 " + name + b"\n" + uu_body(data) + b"`\nend\n"


def b64_lines(data, eol=b"\n"):
    enc = base64.b64encode(data)
    return b"".join(enc[i:i + 60] + eol for i in range(0, len(enc), 60))


@seed("uu.valid__mail-text-base64-part-then-uu-part-of-gzip")
def _():
    z = gz_member(text_tar(900), name=b"t.tar")
    cut = 180
    return (b"From: user@example.com\nSubject: two parts\n\n"
            b"begin-base64 644 part1\n" + b64_lines(z[:cut]) + b"====\n"
            b"\ntext between the parts\n\n" + uu_file(z[cut:], b"part2"))


@seed("uu.boundary__line-lengths-45-63-1-0")
def _():
    c = small_cpio()
    out, pos = b"begin 000 x\n", 0
    for width in (45, 63, 1, 2, 3, 44, 62):
        out += uu_line(c[pos:pos + width])
        pos += width
    return out + uu_body(c[pos:], 63) + b"`\nend\n"


@seed("uu.semantic__line-length-shorter-than-encoded-data")
def _():
    t = small_tar()
    return (b"begin 777 short\n" + uu_body(t[:450])
            + uu_line(t[450:495], declared=20)
            + uu_body(t[495:]) + b"`\nend\n")


@seed("uu.malformed__base64-illegal-characters-and-inner-padding")
def _():
    t = small_tar()
    return (b"begin-base64 644 bad\r\n" + b64_lines(t[:900], b"\r\n")
            + b"QUJD=EFG\r\n" + b"QUJD\x01\x80*?RUZH\r\n"
            + b64_lines(t[900:], b"\r\n") + b"===\r\n")


@seed("uu.truncated__inside-an-encoded-line")
def _():
    s = uu_file(bz2.compress(text_tar(1500)), b"t.tar.bz2")
    return s[:len(s) // 2 + 7]


@seed("uu.oversized__cpio-4g-file-and-overlong-line-count")
def _():
    c = cpio_entry(b"huge.bin", b"tiny data", size=0xFFFFFFFF)
    return (b"begin 644 huge.cpio\n" + uu_body(c)
            + uu_line(b"abc", declared=63) + b"`\nend\n")


# --------------------------------------------------------------------------
# rpm
# --------------------------------------------------------------------------

def rpm_lead(major=3, kind=0, name=b"sample-1.0-1"):
    return struct.pack(">4sBBHH66sHH16x", b"\xed\xab\xee\xdb", major, 0,
                       kind, 1, name, 1, 5)


def rpm_header(entries, nindex=None, hsize=None, version=1):
    index, store = b"", b""
    for tag, typ, count, data in entries:
        align = {3: 2, 4: 4, 5: 8}.get(typ, 1)
        store += b"\0" * (-len(store) % align)
        index += struct.pack(">IIII", tag, typ, len(store), count)
        store += data
    return (b"\x8e\xad\xe8" + bytes([version]) + b"\0" * 4
            + struct.pack(">II",
                          len(entries) if nindex is None else nindex,
                          len(store) if hsize is None else hsize)
            + index + store)


def rpm_string(tag, value):
    return (tag, 6, 1, value + b"\0")


def rpm_main(compressor, **kw):
    return rpm_header([
        rpm_string(1000, b"sample"), rpm_string(1001, b"1.0"),
        rpm_string(1002, b"1"),
        (1004, 9, 1, b"Sample package\0"),
        (1009, 4, 1, struct.pack(">I", 22)),
        rpm_string(1021, b"linux"), rpm_string(1022, b"noarch"),
        rpm_string(1124, b"cpio"), rpm_string(1125, compressor),
        rpm_string(1126, b"9")], **kw)


def rpm_signature(main, payload, size=None, md5=None):
    body = main + payload
    sig = rpm_header([
        rpm_string(269, hashlib.sha1(main).hexdigest().encode()),
        (1000, 4, 1, struct.pack(">I", len(body) if size is None else size)),
        (1004, 7, 16, hashlib.md5(body).digest() if md5 is None else md5)])
    return sig + b"\0" * (-len(sig) % 8)


@seed("rpm.valid__signed-binary-package-gzip-cpio")
def _():
    payload = gz_member(small_cpio())
    main = rpm_main(b"gzip")
    return rpm_lead() + rpm_signature(main, payload) + main + payload


@seed("rpm.boundary__empty-headers-major-4-plain-cpio")
def _():
    return (rpm_lead(major=4, name=b"n" * 65)
            + rpm_header([]) + rpm_header([]) + small_cpio())


@seed("rpm.semantic__source-package-wrong-digest-and-compressor")
def _():
    payload = bz2.compress(small_cpio())
    main = rpm_main(b"xz")
    return (rpm_lead(kind=1)
            + rpm_signature(main, payload, size=1, md5=b"\xff" * 16)
            + main + payload)


@seed("rpm.malformed__main-header-bad-version")
def _():
    payload = lzma_alone(small_cpio())
    main = rpm_main(b"lzma", version=2)
    return rpm_lead() + rpm_signature(main, payload) + main + payload


@seed("rpm.truncated__inside-main-header-index")
def _():
    payload = gz_member(small_cpio())
    main = rpm_main(b"gzip")
    return rpm_lead() + rpm_signature(main, payload) + main[:16 + 16 * 4 + 6]


@seed("rpm.oversized__header-counts-overflow-32-bits")
def _():
    payload = lzma.compress(small_cpio(), format=lzma.FORMAT_XZ,
                            check=lzma.CHECK_CRC32)
    main = rpm_main(b"xz", nindex=0x10000001, hsize=0xFFFFFFF0)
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
                raise ValueError("seed too large: %d bytes" % len(data))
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