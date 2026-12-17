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
import tarfile
import zlib

SEEDS = []
MTIME = 1_000_000_000


def seed(name):
    def register(func):
        SEEDS.append((name, func))
        return func
    return register


def le16(v):
    return struct.pack("<H", v & 0xFFFF)


def le32(v):
    return struct.pack("<I", v & 0xFFFFFFFF)


def le64(v):
    return struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF)


def be16(v):
    return struct.pack(">H", v & 0xFFFF)


def be32(v):
    return struct.pack(">I", v & 0xFFFFFFFF)


def pad_to(data, n):
    return data + b"\0" * (-len(data) % n)


def text(n):
    out = bytearray()
    i = 0
    while len(out) < n:
        out += b"line %d: the quick brown fox %x\n" % (i, i * 7919)
        i += 1
    return bytes(out[:n])


def noise(n, key=b"seed"):
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(key + le32(i)).digest()
        i += 1
    return out[:n]


def get_bits(buf, pos, n):
    value = int.from_bytes(buf, "big")
    return (value >> (len(buf) * 8 - pos - n)) & ((1 << n) - 1)


def set_bits(buf, pos, n, new):
    value = int.from_bytes(buf, "big")
    shift = len(buf) * 8 - pos - n
    value &= ~(((1 << n) - 1) << shift)
    value |= new << shift
    return value.to_bytes(len(buf), "big")


# --------------------------------------------------------------- tar, cpio

def member(name, data=b"", **attrs):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mtime = MTIME
    info.uid = info.gid = 1000
    info.uname = info.gname = "user"
    for key, value in attrs.items():
        setattr(info, key, value)
    return info, data


def tar(members, fmt=tarfile.USTAR_FORMAT, end=True):
    out = b""
    for info, data in members:
        out += info.tobuf(fmt, "utf-8", "surrogateescape")
        out += pad_to(data, 512)
    return out + (b"\0" * 1024 if end else b"")


def newc(name, data=b"", mode=0o100644, ino=1, size=None, crc=False,
         nlink=1):
    raw = name.encode() + b"\0"
    fields = [ino, mode, 1000, 1000, nlink, MTIME,
              len(data) if size is None else size,
              8, 1, 0, 0, len(raw), sum(data) & 0xFFFFFFFF if crc else 0]
    head = b"070702" if crc else b"070701"
    head += b"".join(b"%08x" % f for f in fields)
    return pad_to(head + raw, 4) + pad_to(data, 4)


def newc_archive(*files, crc=False):
    out = b""
    for i, (name, data, mode) in enumerate(files):
        out += newc(name, data, mode, i + 1, crc=crc)
    return out + newc("TRAILER!!!", mode=0, ino=0, crc=crc)


def odc(name, data=b"", mode=0o100644, ino=1):
    raw = name.encode() + b"\0"
    head = b"070707" + b"".join(
        b"%06o" % v for v in (1, ino, mode, 1000, 1000, 1, 0))
    head += b"%011o%06o%011o" % (MTIME, len(raw), len(data))
    return head + raw + data


def bin_cpio(name, data=b"", mode=0o100644, ino=1):
    raw = name.encode() + b"\0"
    head = struct.pack("<13H", 0o070707, 1, ino, mode, 1000, 1000, 1, 0,
                       MTIME >> 16, MTIME & 0xFFFF, len(raw),
                       len(data) >> 16, len(data) & 0xFFFF)
    return head + pad_to(raw, 2) + pad_to(data, 2)


def small_cpio():
    return newc_archive(("dir", b"", 0o040755),
                        ("dir/a.txt", text(300), 0o100644),
                        ("dir/link", b"a.txt", 0o120777))


# ------------------------------------------------------------------- gzip

def deflate(data, level=9):
    c = zlib.compressobj(level, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


def gz(data, name=None, comment=None, extra=None, hcrc=False, body=None,
       crc=None, isize=None, bad_hcrc=False):
    flags = ((2 if hcrc else 0) | (4 if extra is not None else 0)
             | (8 if name is not None else 0)
             | (16 if comment is not None else 0))
    head = b"\x1f\x8b\x08" + bytes([flags]) + le32(MTIME) + b"\x02\x03"
    if extra is not None:
        head += le16(len(extra)) + extra
    if name is not None:
        head += name + b"\0"
    if comment is not None:
        head += comment + b"\0"
    if hcrc:
        head += le16(zlib.crc32(head) ^ (0x5555 if bad_hcrc else 0))
    if body is None:
        body = deflate(data)
    return (head + body + le32(zlib.crc32(data) if crc is None else crc)
            + le32(len(data) if isize is None else isize))


@seed("gzip.valid__all-header-fields-two-members-concatenated-tars")
def _():
    one = tar([member("first.txt", text(200))])
    two = tar([member("second.txt", b"second\n"),
               member("sym", type=tarfile.SYMTYPE, linkname="second.txt")])
    return (gz(one, b"one.tar", b"a comment", b"AP\x04\x00abcd", True)
            + gz(two, b"two.tar"))


@seed("gzip.boundary__24-nested-filters-empty-extra-and-name")
def _():
    # libarchive accepts fewer than 25 stacked filters.
    stored = (b"\x00" + le16(0) + le16(0xFFFF)
              + b"\x01" + le16(1) + le16(0xFFFE) + b"A")
    data = gz(b"A", name=b"", comment=b"", extra=b"", body=stored)
    for _i in range(23):
        data = gz(data)
    return data


@seed("gzip.semantic__wrong-crc-isize-and-header-crc")
def _():
    first = gz(text(400), b"raw.txt", hcrc=True, bad_hcrc=True,
               crc=0xDEADBEEF, isize=7)
    return first + gz(b"tail after a bad trailer\n")


@seed("gzip.malformed__reserved-deflate-block-type")
def _():
    data = text(64)
    body = b"\x00" + le16(len(data)) + le16(~len(data)) + data
    return gz(data, b"bad-block", body=body + b"\x07" + noise(20))


@seed("gzip.truncated__after-sync-flush-in-cpio")
def _():
    data = newc_archive(("a", text(900), 0o100644),
                        ("b", noise(300), 0o100600))
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    first = c.compress(data[:600]) + c.flush(zlib.Z_SYNC_FLUSH)
    second = c.compress(data[600:]) + c.flush()
    return (b"\x1f\x8b\x08\x00" + le32(0) + b"\x00\xff"
            + first + second[:len(second) // 2])


@seed("gzip.oversized__second-member-extra-length-65535")
def _():
    return (gz(text(150), b"ok.txt")
            + b"\x1f\x8b\x08\x0c" + le32(MTIME) + b"\x00\x03"
            + le16(0xFFFF) + b"XX\xf0\xffshort")


# ------------------------------------------------------------------ bzip2
# First block: magic at bit 32, CRC at 80, randomised flag at 112,
# origPtr at 113, symbol map at 137.

@seed("bzip2.valid__two-streams-tar-with-mac-metadata")
def _():
    finder = b"\0" * 32
    apple = (b"\x00\x05\x16\x07\x00\x02\x00\x00" + b"Mac OS X        "
             + be16(1) + be32(9) + be32(38) + be32(len(finder)) + finder)
    data = tar([member("._file.txt", apple),
                member("file.txt", text(300))])
    return bz2.compress(data[:700], 1) + bz2.compress(data[700:], 9)


@seed("bzip2.boundary__empty-stream-then-run-length-limits")
def _():
    runs = b"".join(bytes([65 + i]) * n for i, n in
                    enumerate((1, 3, 4, 5, 254, 255, 256, 258, 259, 260)))
    return bz2.compress(b"", 1) + bz2.compress(runs, 9)


@seed("bzip2.semantic__randomised-flag-on-normal-block")
def _():
    return set_bits(bz2.compress(text(3000), 2), 112, 1, 1)


@seed("bzip2.malformed__origptr-outside-block")
def _():
    good = bz2.compress(b"good stream first\n", 1)
    return good + set_bits(bz2.compress(text(500), 1), 113, 24, 0xFFFFFF)


@seed("bzip2.truncated__second-stream-in-huffman-data")
def _():
    data = b"".join((odc("one", text(400)), odc("two", noise(200), ino=2),
                     odc("TRAILER!!!", mode=0, ino=0)))
    second = bz2.compress(data[300:], 5)
    return bz2.compress(data[:300], 5) + second[:len(second) * 2 // 3]


@seed("bzip2.oversized__selector-count-32767")
def _():
    data = bz2.compress(text(800), 9)
    used = get_bits(data, 137, 16).bit_count()
    return set_bits(data, 137 + 16 + 16 * used + 3, 15, 32767)


# --------------------------------------------------------------- compress

def lzw(data, maxbits=16, clear_at=(), header=None):
    maxcode = 1 << maxbits
    acc = nbits = section = 0
    width, free, have_old = 9, 257, False
    table = {bytes([i]): i for i in range(256)}
    nxt = 257

    def emit(code):
        nonlocal acc, nbits, width, free, have_old, section
        acc |= code << nbits
        nbits += width
        if have_old and free < maxcode:
            free += 1
        have_old = True
        if free > (1 << width) - 1 and width < maxbits:
            width += 1
            section = nbits

    w = b""
    for i, byte in enumerate(data):
        if i in clear_at and w:
            emit(table[w])
            acc |= 256 << nbits
            nbits += width
            # Codes are written in groups of eight; fill up the group.
            nbits += -(nbits - section) % (width * 8)
            section = nbits
            width, free, have_old = 9, 257, False
            table = {bytes([k]): k for k in range(256)}
            nxt = 257
            w = b""
        wb = w + bytes([byte])
        if wb in table:
            w = wb
        else:
            emit(table[w])
            if nxt < maxcode:
                table[wb] = nxt
                nxt += 1
            w = bytes([byte])
    if w:
        emit(table[w])
    if header is None:
        header = 0x80 | maxbits
    return (b"\x1f\x9d" + bytes([header])
            + acc.to_bytes((nbits + 7) // 8, "little"))


def pack9(codes):
    acc = 0
    for i, code in enumerate(codes):
        acc |= code << (9 * i)
    return acc.to_bytes((9 * len(codes) + 7) // 8, "little")


@seed("compress.valid__16-bit-clear-code-and-width-change-tar")
def _():
    data = tar([member("lzw.txt", text(1500)),
                member("noise.bin", noise(600))])
    return lzw(data, 16, clear_at=(1300,))


@seed("compress.boundary__9-bit-maximum-full-dictionary")
def _():
    return lzw(noise(700) + text(300), 9)


@seed("compress.semantic__clear-codes-without-block-mode-flag")
def _():
    return lzw(text(700), 14, clear_at=(200, 450), header=14)


@seed("compress.malformed__code-beyond-next-free-entry")
def _():
    codes = list(b"valid literals, then ") + [257, 258, 400, 65, 66]
    return b"\x1f\x9d\x90" + pack9(codes)


@seed("compress.truncated__in-padding-after-clear-code")
def _():
    # 21 literals and a clear code use 25 bytes; the group needs 27.
    return b"\x1f\x9d\x8c" + pack9(list(b"cut after clear code!") + [256])


@seed("compress.oversized__cpio-file-size-4gib")
def _():
    return lzw(newc("huge.bin", text(100), size=0xFFFFFFFF), 12)


# --------------------------------------------------------------------- xz

def vli(v):
    out = bytearray()
    while v >= 0x80:
        out.append(v & 0x7F | 0x80)
        v >>= 7
    out.append(v)
    return bytes(out)


def xz_block(data, check=1, sizes=False, dict_byte=8, filter_id=0x21):
    body = lzma.compress(data, lzma.FORMAT_RAW, filters=[
        {"id": lzma.FILTER_LZMA2, "dict_size": 65536}])
    head = bytes([0xC0 if sizes else 0])
    if sizes:
        head += vli(len(body)) + vli(len(data))
    head += vli(filter_id) + b"\x01" + bytes([dict_byte])
    size = (len(head) + 1 + 3) // 4 * 4
    head = pad_to(bytes([size // 4]) + head, 4)
    head += le32(zlib.crc32(head))
    if check == 1:
        tail = le32(zlib.crc32(data))
    elif check == 10:
        tail = hashlib.sha256(data).digest()
    else:
        tail = b""
    record = (len(head) + len(body) + len(tail), len(data))
    return head + pad_to(body, 4) + tail, record


def xz_stream(blocks, check=1, records=None):
    flags = bytes([0, check])
    if records is None:
        records = [record for _data, record in blocks]
    index = b"\0" + vli(len(records))
    for unpadded, size in records:
        index += vli(unpadded) + vli(size)
    index = pad_to(index, 4)
    index += le32(zlib.crc32(index))
    footer = le32(len(index) // 4 - 1) + flags
    return (b"\xfd7zXZ\0" + flags + le32(zlib.crc32(flags))
            + b"".join(data for data, _record in blocks)
            + index + le32(zlib.crc32(footer)) + footer + b"YZ")


@seed("xz.valid__x86-and-delta-filters-stream-padding-pax-tar")
def _():
    code = b"".join(b"\xe8" + le32(i * 16) + b"\x90\x55\x89" for i in range(40))
    data = tar([member("code.bin", code,
                       pax_headers={"comment": "seed",
                                    "SCHILY.xattr.user.k": "v",
                                    "atime": "1000000001.5"}),
                member("caf\u00e9.txt", b"utf-8 name\n")],
               tarfile.PAX_FORMAT)
    lz2 = {"id": lzma.FILTER_LZMA2, "dict_size": 65536}
    one = lzma.compress(data[:1500], lzma.FORMAT_XZ, lzma.CHECK_CRC64,
                        filters=[{"id": lzma.FILTER_X86}, lz2])
    two = lzma.compress(data[1500:], lzma.FORMAT_XZ, lzma.CHECK_SHA256,
                        filters=[{"id": lzma.FILTER_DELTA, "dist": 4}, lz2])
    return one + b"\0" * 8 + two


@seed("xz.boundary__empty-and-one-byte-blocks-no-check")
def _():
    return xz_stream([xz_block(b"", 0, True), xz_block(b"x", 0, True),
                      xz_block(text(200), 0)], 0)


@seed("xz.semantic__index-size-differs-from-block")
def _():
    blocks = [xz_block(text(250), 10, True), xz_block(b"second", 10)]
    records = [blocks[0][1], (blocks[1][1][0], blocks[1][1][1] + 1)]
    return xz_stream(blocks, 10, records)


@seed("xz.malformed__unknown-filter-id-in-second-block")
def _():
    return xz_stream([xz_block(text(120)),
                      xz_block(b"never decoded", filter_id=0x3F)])


@seed("xz.truncated__arm-filter-in-lzma2-chunk")
def _():
    code = b"".join(le32(0xEB000000 | i * 3) for i in range(150))
    data = newc_archive(("arm.bin", code + noise(200), 0o100755), crc=True)
    out = lzma.compress(data, lzma.FORMAT_XZ, lzma.CHECK_CRC32, filters=[
        {"id": lzma.FILTER_ARM},
        {"id": lzma.FILTER_LZMA2, "dict_size": 65536}])
    return out[:len(out) * 3 // 5]


@seed("xz.oversized__4gib-dictionary-over-memory-limit")
def _():
    return xz_stream([xz_block(text(100)),
                      xz_block(text(100), dict_byte=40)])


# ------------------------------------------------------------------- lzma

def alone(data, dict_size=65536, lc=3, lp=0, pb=2, size=None, props=None):
    out = bytearray(lzma.compress(data, lzma.FORMAT_ALONE, filters=[
        {"id": lzma.FILTER_LZMA1, "dict_size": dict_size,
         "lc": lc, "lp": lp, "pb": pb}]))
    out[1:5] = le32(dict_size)
    if size is not None:
        out[5:13] = le64(size)
    if props is not None:
        out[0] = props
    return bytes(out)


@seed("lzma.valid__3mib-dictionary-binary-cpio")
def _():
    data = (bin_cpio("bin.txt", text(301))
            + bin_cpio("TRAILER!!!", mode=0, ino=0))
    return alone(data, 3 << 20)


@seed("lzma.boundary__minimum-dictionary-known-size-one")
def _():
    return alone(b"Z", 4096, size=1)


@seed("lzma.semantic__known-size-smaller-than-data")
def _():
    return alone(tar([member("short.txt", text(400))]), size=600)


@seed("lzma.malformed__largest-property-byte-lc8-lp4")
def _():
    # 224 passes the bidder, but liblzma requires lc + lp <= 4.
    return alone(text(200), props=224)


@seed("lzma.truncated__lc0-lp2-pb0-range-coder-data")
def _():
    out = alone(b"".join(le32(i * i) for i in range(200)), 1 << 16, 0, 2, 0)
    return out[:len(out) // 2]


@seed("lzma.oversized__known-size-1tib")
def _():
    out = alone(text(300), 1 << 20, size=1 << 40)
    return out[:-6]


# ------------------------------------------------------------------- lzip

def lzip(data, version=1, dict_byte=16, crc=None, dsize=None, msize=None,
         first=None):
    body = bytearray(lzma.compress(data, lzma.FORMAT_RAW, filters=[
        {"id": lzma.FILTER_LZMA1,
         "dict_size": 4096 if dict_byte == 12 else 32768,
         "lc": 3, "lp": 0, "pb": 2}]))
    if first is not None:
        body[0] = first
    out = b"LZIP" + bytes([version, dict_byte]) + bytes(body)
    out += le32(zlib.crc32(data) if crc is None else crc)
    out += le64(len(data) if dsize is None else dsize)
    if version == 1:
        out += le64(len(out) + 8 if msize is None else msize)
    return out


@seed("lzip.valid__two-members-fractional-dictionary-gnu-tar")
def _():
    data = tar([member("long/" * 25 + "name.txt", text(200)),
                member("hard", type=tarfile.LNKTYPE, linkname="x" * 120)],
               tarfile.GNU_FORMAT)
    return lzip(data[:900], dict_byte=0x30) + lzip(data[900:], dict_byte=17)


@seed("lzip.boundary__4kib-dictionary-empty-and-one-byte-members")
def _():
    return (lzip(b"", dict_byte=12) + lzip(b"1", dict_byte=12)
            + lzip(text(5000), dict_byte=12))


@seed("lzip.semantic__trailer-data-size-off-by-one")
def _():
    return lzip(text(220), dsize=221) + lzip(b"next member\n")


@seed("lzip.malformed__nonzero-first-range-coder-byte")
def _():
    return lzip(b"good member\n") + lzip(text(200), first=1)


@seed("lzip.truncated__version-0-inside-trailer")
def _():
    return lzip(small_cpio(), version=0)[:-5]


@seed("lzip.oversized__huge-trailer-sizes-and-tar-entry")
def _():
    data = tar([member("huge", text(100), size=1 << 40)],
               tarfile.GNU_FORMAT, end=False)
    return lzip(data, dict_byte=26, dsize=1 << 62, msize=(1 << 63) - 1)


# -------------------------------------------------------------------- lz4

def xxh32(data, start=0):
    p1, p2, p3, p4, p5 = (2654435761, 2246822519, 3266489917,
                          668265263, 374761393)
    mask = 0xFFFFFFFF

    def rol(x, r):
        x &= mask
        return ((x << r) | (x >> (32 - r))) & mask

    n, i = len(data), 0
    if n >= 16:
        v = [(start + p1 + p2) & mask, (start + p2) & mask, start,
             (start - p1) & mask]
        while i + 16 <= n:
            for k, lane in enumerate(struct.unpack_from("<4I", data, i)):
                v[k] = rol(v[k] + lane * p2, 13) * p1 & mask
            i += 16
        h = rol(v[0], 1) + rol(v[1], 7) + rol(v[2], 12) + rol(v[3], 18)
    else:
        h = start + p5
    h = (h + n) & mask
    while i + 4 <= n:
        h = rol(h + struct.unpack_from("<I", data, i)[0] * p3, 17) * p4 & mask
        i += 4
    while i < n:
        h = rol(h + data[i] * p5, 11) * p1 & mask
        i += 1
    h = (h ^ (h >> 15)) * p2 & mask
    h = (h ^ (h >> 13)) * p3 & mask
    return h ^ (h >> 16)


def lz4_length(v):
    out = b""
    if v >= 15:
        v -= 15
        out = b"\xff" * (v // 255) + bytes([v % 255])
    return out


def lz4_block(data, prefix=b""):
    buf = prefix + data
    n = len(buf)
    i = anchor = len(prefix)
    table = {buf[k:k + 4]: k for k in range(max(0, len(prefix) - 3))}
    out = bytearray()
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
        lit = i - anchor
        out.append(min(lit, 15) << 4 | min(m - 4, 15))
        out += lz4_length(lit) + buf[anchor:i] + le16(i - cand)
        out += lz4_length(m - 4)
        i += m
        anchor = i
    lit = n - anchor
    out.append(min(lit, 15) << 4)
    out += lz4_length(lit) + buf[anchor:]
    return bytes(out)


def lz4_frame(blocks, linked=False, block_sum=False, size=None,
              content=None, bd=4, end=True):
    """blocks: (size field, payload); content: checksum value or None."""
    flags = (0x40 | (0 if linked else 0x20) | (0x10 if block_sum else 0)
             | (0x08 if size is not None else 0)
             | (0x04 if content is not None else 0))
    desc = bytes([flags, bd << 4])
    if size is not None:
        desc += le64(size)
    out = le32(0x184D2204) + desc + bytes([xxh32(desc) >> 8 & 0xFF])
    for field, payload in blocks:
        out += le32(field) + payload
        if block_sum:
            out += le32(xxh32(payload))
    if end:
        out += le32(0)
        if content is not None:
            out += le32(content)
    return out


def packed(data, prefix=b""):
    block = lz4_block(data, prefix)
    return len(block), block


def stored(data):
    return len(data) | 0x80000000, data


@seed("lz4.valid__checksums-skippable-and-legacy-frames-sparse-tar")
def _():
    sparse = pad_to(b"2\n0\n5\n1000\n5\n", 512) + b"helloworld"
    data = tar([member("GNUSparseFile.0/sparse", sparse, pax_headers={
        "GNU.sparse.major": "1", "GNU.sparse.minor": "0",
        "GNU.sparse.name": "sparse", "GNU.sparse.realsize": "1005"}),
        member("after.txt", text(200))], tarfile.PAX_FORMAT)
    a, b = data[:1800], data[1800:]
    frame = lz4_frame([packed(a[:1000]), stored(a[1000:1100]),
                       packed(a[1100:])],
                      block_sum=True, size=len(a), content=xxh32(a))
    skip = le32(0x184D2A53) + le32(9) + b"skip this"
    block = lz4_block(b)
    return frame + skip + le32(0x184C2102) + le32(len(block)) + block


@seed("lz4.boundary__linked-full-64kib-block-then-one-byte")
def _():
    unit = text(500)
    full = (unit * 132)[:65536]
    more = (unit * 134)[65536:65536 + 400]
    content = full + more + b"!"
    return lz4_frame([packed(full), packed(more, full), stored(b"!")],
                     linked=True, content=xxh32(content))


@seed("lz4.semantic__wrong-content-size-and-checksum")
def _():
    data = text(350)
    return (lz4_frame([packed(data)], size=12, content=xxh32(data) ^ 1, bd=5)
            + lz4_frame([stored(b"second frame\n")]))


@seed("lz4.malformed__match-offset-before-block-start")
def _():
    bad = b"\x44ABCD" + le16(0x1000) + b"\x50EFGHI"
    return lz4_frame([packed(text(200)), (len(bad), bad)])


@seed("lz4.truncated__legacy-frame-in-block")
def _():
    block = lz4_block(small_cpio())
    return le32(0x184C2102) + le32(len(block)) + block[:len(block) * 2 // 3]


@seed("lz4.oversized__stored-block-announces-4mib")
def _():
    return lz4_frame([packed(text(150)), (0x80000000 | 4 << 20, text(60))],
                     bd=7, size=1 << 50, end=False)


# --------------------------------------------------------------------- uu

def uu_line(data, claim=None):
    def char(v):
        return 96 if v == 0 else 32 + v

    out = bytearray([char(len(data) if claim is None else claim)])
    for i in range(0, len(data), 3):
        a, b, c = data[i:i + 3].ljust(3, b"\0")
        out += bytes(map(char, (a >> 2, (a & 3) << 4 | b >> 4,
                                (b & 15) << 2 | c >> 6, c & 63)))
    return bytes(out) + b"\n"


def uu(data, name=b"file", mode=b"644"):
    lines = [uu_line(data[i:i + 45]) for i in range(0, len(data), 45)]
    return (b"begin " + mode + b" " + name + b"\n" + b"".join(lines)
            + b"`\nend\n")


def b64_lines(data, eol=b"\n"):
    return [base64.b64encode(data[i:i + 45]) + eol
            for i in range(0, len(data), 45)]


@seed("uu.valid__mail-text-before-begin-gzip-tar")
def _():
    data = gz(tar([member("mail.txt", text(150)),
                   member("fifo", type=tarfile.FIFOTYPE)]))
    return (b"From: user@example.com\nSubject: archive\n\n"
            + uu(data, b"mail.tar.gz", b"755"))


@seed("uu.boundary__line-lengths-1-2-3-44-45-63-0")
def _():
    body = b"".join(uu_line(text(n)) for n in (1, 2, 3, 44, 45, 63))
    return b"begin 000 l\n" + body + b"`\nend\n"


@seed("uu.semantic__length-character-smaller-than-line")
def _():
    data = text(135)
    return (b"begin 644 contradictory\n" + uu_line(data[:45])
            + uu_line(data[45:90], claim=30) + uu_line(data[90:])
            + b"`\nend\n" + uu(b"second section\n", b"two"))


@seed("uu.malformed__base64-illegal-characters-no-end-line")
def _():
    lines = b64_lines(text(180))
    lines[2] = lines[2][:20] + b"\x01*~" + lines[2][23:]
    return b"begin-base64 644 bad\n" + b"".join(lines) + b"end\n"


@seed("uu.truncated__base64-crlf-bzip2-cpio-in-line")
def _():
    out = (b"begin-base64 600 c.bz2\r\n"
           + b"".join(b64_lines(bz2.compress(small_cpio()), b"\r\n")))
    return out[:len(out) * 3 // 4 + 1]


@seed("uu.oversized__base64-pax-tar-size-2-pow-62")
def _():
    data = tar([member("huge.bin", text(90), size=1 << 62)],
               tarfile.PAX_FORMAT, end=False)
    return (b"begin-base64 644 huge.tar\n" + b"".join(b64_lines(data))
            + b"====\n")


# -------------------------------------------------------------------- rpm

INT32, STRING, BINARY = 4, 6, 7


def rpm_lead(major=3, kind=0, name=b"seed-1.0-1"):
    return (b"\xed\xab\xee\xdb" + bytes([major, 0]) + be16(kind) + be16(1)
            + name.ljust(66, b"\0") + be16(1) + be16(5) + b"\0" * 16)


def rpm_header(tags, magic=b"\x8e\xad\xe8\x01", nindex=None, hsize=None):
    index = store = b""
    for tag, kind, value in tags:
        if kind == INT32:
            store = pad_to(store, 4)
            value, count = be32(value), 1
        elif kind == STRING:
            value, count = value + b"\0", 1
        else:
            count = len(value)
        index += be32(tag) + be32(kind) + be32(len(store)) + be32(count)
        store += value
    return (magic + b"\0" * 4
            + be32(len(tags) if nindex is None else nindex)
            + be32(len(store) if hsize is None else hsize) + index + store)


def rpm_tags(compressor):
    return [(1000, STRING, b"seed"), (1001, STRING, b"1.0"),
            (1002, STRING, b"1"), (1009, INT32, 300),
            (1124, STRING, b"cpio"), (1125, STRING, compressor),
            (1126, STRING, b"9")]


def rpm_signature(rest):
    return pad_to(rpm_header([(1000, INT32, len(rest)),
                              (1004, BINARY, hashlib.md5(rest).digest())]), 8)


@seed("rpm.valid__signature-header-gzip-crc-cpio")
def _():
    payload = newc_archive(("./usr", b"", 0o040755),
                           ("./usr/seed", text(300), 0o100755), crc=True)
    rest = rpm_header(rpm_tags(b"gzip")) + gz(payload)
    return rpm_lead() + rpm_signature(rest) + rest


@seed("rpm.boundary__empty-headers-major-4-plain-odc-cpio")
def _():
    payload = odc("plain", b"x") + odc("TRAILER!!!", mode=0, ino=0)
    one = rpm_header([(1000, INT32, 0)])
    return (rpm_lead(4) + rpm_header([]) + one + rpm_header([]) + payload)


@seed("rpm.semantic__source-package-wrong-size-and-compressor-tag")
def _():
    rest = rpm_header(rpm_tags(b"xz")) + bz2.compress(small_cpio())
    signature = pad_to(rpm_header([(1000, INT32, 5),
                                   (1004, BINARY, b"\xff" * 16)]), 8)
    return rpm_lead(kind=1) + signature + rest


@seed("rpm.malformed__signature-header-version-2")
def _():
    rest = rpm_header(rpm_tags(b"gzip")) + gz(small_cpio())
    bad = rpm_header([(1000, INT32, len(rest))], magic=b"\x8e\xad\xe8\x02")
    return rpm_lead() + pad_to(bad, 8) + rest


@seed("rpm.truncated__inside-main-header-store")
def _():
    rest = rpm_header(rpm_tags(b"lzma"))
    return rpm_lead() + rpm_signature(rest) + rest[:-12]


@seed("rpm.oversized__index-count-overflows-32-bit-length")
def _():
    # 0x10000000 entries of 16 bytes are exactly 2**32 bytes.
    head = rpm_header([], nindex=0x10000000, hsize=32) + b"S" * 32
    rest = head + alone(small_cpio())
    return rpm_lead() + rpm_signature(rest) + rest


# ------------------------------------------------------------------- main

def main():
    if len(sys.argv) != 2:
        print("usage: generate.py OUTPUT_DIRECTORY", file=sys.stderr)
        return 2
    written = 0
    for name, build in SEEDS:
        try:
            data = build()
            if len(data) >= 65536:
                raise ValueError("seed is too large: %d bytes" % len(data))
            with open(os.path.join(sys.argv[1], name), "wb") as handle:
                handle.write(data)
            written += 1
        except Exception as exc:
            print("%s: %s: %s" % (name, type(exc).__name__, exc),
                  file=sys.stderr)
    print("wrote %d of %d seeds" % (written, len(SEEDS)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
```