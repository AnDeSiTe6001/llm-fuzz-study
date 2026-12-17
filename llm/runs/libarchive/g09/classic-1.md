```python
#!/usr/bin/env python3
"""Generate deterministic seed files for fuzzing libarchive's readers."""
import binascii
import bz2
import gzip
import hashlib
import heapq
import lzma
import os
import struct
import sys
import zlib
from collections import Counter

SEEDS = []
MTIME = 1700000000


def seed(name):
    def register(func):
        SEEDS.append((name, func))
        return func
    return register


def u8(v):
    return struct.pack("<B", v)


def u16(v):
    return struct.pack("<H", v)


def u32(v):
    return struct.pack("<I", v)


def u64(v):
    return struct.pack("<Q", v)


def pad(data, n, fill=b"\0"):
    return data + fill * (-len(data) % n)


def text(n):
    out = bytearray()
    i = 0
    while len(out) < n:
        out += b"%d: the quick brown fox %d jumps over lazy dogs\n" % (i, i * 7 % 31)
        i += 1
    return bytes(out[:n])


# ---------------------------------------------------------------- bit coding

class Bits:
    """MSB-first bit writer."""

    def __init__(self):
        self.v = 0
        self.n = 0

    def put(self, value, count):
        self.v = (self.v << count) | (value & ((1 << count) - 1))
        self.n += count

    def take(self, align=8):
        fill = -self.n % align
        self.put(0, fill)
        out = self.v.to_bytes(self.n // 8, "big")
        self.v = self.n = 0
        return out


def huff_lengths(freq, size, limit=16):
    """Complete Huffman code lengths; always uses at least two symbols."""
    freq = dict(freq)
    for s in range(size):
        if len(freq) >= 2:
            break
        freq.setdefault(s, 1)
    while True:
        lengths = [0] * size
        heap = [(f, s, (s,)) for s, f in freq.items()]
        heapq.heapify(heap)
        while len(heap) > 1:
            a = heapq.heappop(heap)
            b = heapq.heappop(heap)
            for s in a[2] + b[2]:
                lengths[s] += 1
            heapq.heappush(heap, (a[0] + b[0], min(a[1], b[1]), a[2] + b[2]))
        if max(lengths) <= limit:
            return lengths
        freq = {s: (f + 1) // 2 for s, f in freq.items()}


def huff_codes(lengths):
    out = {}
    code = 0
    for n in range(1, 17):
        for s, length in enumerate(lengths):
            if length == n:
                out[s] = (code, n)
                code += 1
        code <<= 1
    return out


def lz_parse(data, start, end, maxlen, window):
    """Greedy LZ77: yields integers (literals) and (length, distance)."""
    last = {}
    for i in range(start):
        last[data[i:i + 3]] = i
    out = []
    i = start
    while i < end:
        j = last.get(data[i:i + 3], -1) if i + 3 <= end else -1
        n = 0
        if j >= 0 and i - j <= window:
            while n < maxlen and i + n < end and data[j + n] == data[i + n]:
                n += 1
        if n >= 3:
            out.append((n, i - j))
            step = n
        else:
            out.append(data[i])
            step = 1
        for k in range(i, i + step):
            last[data[k:k + 3]] = k
        i += step
    return out


# ---------------------------------------------------------------------- tar

def fit(b, n):
    return b[:n].ljust(n, b"\0")


def tar_num(v, width):
    if isinstance(v, bytes):
        return fit(v, width)
    if 0 <= v < 8 ** (width - 1):
        return b"%0*o\0" % (width - 1, v)
    raw = bytearray(v.to_bytes(width, "big", signed=True))
    raw[0] |= 0x80
    return bytes(raw)


USTAR = b"ustar\x0000"
GNU = b"ustar  \0"
V7 = b"\0" * 8


def tar_header(name, size=0, kind=b"0", mode=0o644, uid=1000, gid=1000,
               mtime=MTIME, link=b"", magic=USTAR, uname=b"user",
               gname=b"user", major=0, minor=0, tail=b"", sum_delta=0):
    if magic == V7:
        uname = gname = b""
        devs = b"\0" * 16
    else:
        devs = tar_num(major, 8) + tar_num(minor, 8)
    first = (fit(name, 100) + tar_num(mode, 8) + tar_num(uid, 8) +
             tar_num(gid, 8) + tar_num(size, 12) + tar_num(mtime, 12))
    last = (kind + fit(link, 100) + magic + fit(uname, 32) + fit(gname, 32) +
            devs + fit(tail, 167))
    total = sum(first) + sum(last) + 8 * 32 + sum_delta
    block = first + b"%06o\0 " % total + last
    assert len(block) == 512
    return block


def tar_file(name, data=b"", **kw):
    kw.setdefault("size", len(data))
    return tar_header(name, **kw) + pad(data, 512)


TAR_END = b"\0" * 1024


def pax_record(key, value):
    body = b" " + key + b"=" + value + b"\n"
    n = len(body)
    while len(str(n)) + len(body) != n:
        n = len(str(n)) + len(body)
    return str(n).encode() + body


def pax(records, kind=b"x"):
    body = b"".join(pax_record(k, v) for k, v in records)
    return tar_file(b"PaxHeaders/entry", body, kind=kind)


def gnu_sparse(name, segments, realsize):
    data = b"".join(bytes([65 + i % 26]) * n for i, (_, n) in enumerate(segments))
    cells = [tar_num(o, 12) + tar_num(n, 12) for o, n in segments]
    rest = cells[4:]
    tail = (tar_num(MTIME, 12) + tar_num(MTIME, 12) + tar_num(0, 12) +
            b"\0" * 5 + fit(b"".join(cells[:4]), 96) +
            (b"\1" if rest else b"\0") + tar_num(realsize, 12))
    out = tar_header(name, size=len(data), kind=b"S", magic=GNU, tail=tail)
    while rest:
        now, rest = rest[:21], rest[21:]
        out += fit(b"".join(now), 504) + (b"\1" if rest else b"\0") + b"\0" * 7
    return out + pad(data, 512)


@seed("tar.valid__v7-then-concatenated-ustar-links")
def _():
    old = (tar_file(b"old/", kind=b"\0", magic=V7, mode=0o755) +
           tar_file(b"old/file", b"v7 data\n", kind=b"\0", magic=V7))
    new = (tar_file(b"dir/", kind=b"5", mode=0o755) +
           tar_file(b"leaf.txt", b"hello\n", tail=b"a/long/prefix/directory") +
           tar_file(b"hard", kind=b"1", link=b"a/long/prefix/directory/leaf.txt") +
           tar_file(b"soft", kind=b"2", link=b"leaf.txt", mode=0o777) +
           tar_file(b"null", kind=b"3", major=1, minor=3) +
           tar_file(b"sda", kind=b"4", major=8, minor=0) +
           tar_file(b"fifo", kind=b"6") +
           tar_file(b"contiguous", b"c" * 20, kind=b"7"))
    return old + TAR_END + new + TAR_END


@seed("tar.valid__gnu-longname-longlink-sparse-extended")
def _():
    name = b"deep/" * 30 + b"file"
    link = b"target/" * 25 + b"file"
    segments = [(i * 8192, 512) for i in range(6)] + [(50000, 0)]
    return (tar_file(b"volume-label", kind=b"V", magic=GNU) +
            tar_file(b"dump/", b"Yfile\0Ddir\0\0", kind=b"D", magic=GNU) +
            tar_file(b"././@LongLink", link + b"\0", kind=b"K", magic=GNU) +
            tar_file(b"././@LongLink", name + b"\0", kind=b"L", magic=GNU) +
            tar_file(name, kind=b"2", link=link, magic=GNU) +
            gnu_sparse(b"sparse.bin", segments, 50000) +
            tar_file(b"big-ids", b"x", magic=GNU, uid=3000000000,
                     gid=2500000, mtime=-5) + TAR_END)


@seed("tar.valid__pax-sparse-1-0-xattr-acl")
def _():
    body = pad(b"2\n0\n512\n16384\n100\n", 512) + b"A" * 512 + b"B" * 100
    return (pax([(b"comment", b"global"), (b"gname", b"staff")], b"g") +
            pax([(b"GNU.sparse.major", b"1"), (b"GNU.sparse.minor", b"0"),
                 (b"GNU.sparse.name", b"real/sparse-name"),
                 (b"GNU.sparse.realsize", b"16484"),
                 (b"mtime", b"1700000000.123456789"),
                 (b"atime", b"1700000001.5"),
                 (b"LIBARCHIVE.creationtime", b"1600000000.25")]) +
            tar_file(b"GNUSparseFile.0/sparse-name", body) +
            pax([(b"hdrcharset", b"BINARY"),
                 (b"path", b"caf\xe9/\xff-name"),
                 (b"SCHILY.xattr.user.raw", b"a\0b"),
                 (b"LIBARCHIVE.xattr.user.b%2564", b"aGVsbG8gd29ybGQ"),
                 (b"SCHILY.acl.access",
                  b"user::rw-,user:lp:r--:7,group::r--,mask::r--,other::---"),
                 (b"SCHILY.fflags", b"nodump,uappnd"),
                 (b"SCHILY.dev", b"2049"), (b"SCHILY.ino", b"123456"),
                 (b"SCHILY.nlink", b"2"),
                 (b"RHT.security.selinux", b"system_u:object_r:etc_t:s0")]) +
            tar_file(b"fallback", b"attributes\n") +
            pax([(b"SCHILY.acl.ace",
                  b"owner@:rwxp--aARWcCos:-------:allow,"
                  b"group:staff:r-x---a-R-c--s:fd-----:deny:20,"
                  b"everyone@:r-----a-R-c--s:-------:allow"),
                 (b"SCHILY.acl.default", b"user::rwx,group::r-x,other::r-x"),
                 (b"path", "d\u00fcr/".encode())]) +
            tar_file(b"dur/", kind=b"5", mode=0o755) + TAR_END)


@seed("tar.valid__uuencode-bzip2-mac-metadata-solaris-acl")
def _():
    finder = b"TEXTttxt" + b"\0" * 24
    double = (struct.pack(">II16sH", 0x00051607, 0x00020000, b"Mac OS X", 1) +
              struct.pack(">III", 9, 38, len(finder)) + finder)
    acl = b"1000005\0user::rwx,user:lp:--x:71,group::r-x,mask:r-x,other:r--\0"
    nfs4 = (b"3000002\0owner@:rwxpdDaARWcCos:-------:allow,"
            b"everyone@:r-----a-R-c--s:-------:allow\0")
    tar = (tar_file(b"dir/._note.txt", double) +
           tar_file(b"dir/note.txt", b"note\n") +
           tar_file(b"acl-data", acl, kind=b"A") +
           tar_file(b"posix-acl", b"one\n") +
           tar_file(b"acl-data", nfs4, kind=b"A") +
           tar_file(b"nfs4-acl", b"two\n") + TAR_END)
    packed = bz2.compress(tar)
    lines = [binascii.b2a_uu(packed[i:i + 45], backtick=True)
             for i in range(0, len(packed), 45)]
    return b"begin 644 a.tar.bz2\n" + b"".join(lines) + b"`\nend\n"


@seed("tar.boundary__full-name-fields-block-edge-sizes")
def _():
    out = tar_file(b"n" * 100, tail=b"p" * 155, mtime=b"7" * 12,
                   mode=b"00007777", uid=b"77777777", gid=b"77777777",
                   uname=b"u" * 32, gname=b"g" * 32)
    for n in (0, 1, 511, 512, 513):
        out += tar_file(b"size-%d" % n, b"z" * n)
    return out + TAR_END


@seed("tar.boundary__pax-integer-limits-sparse-0-1")
def _():
    return (pax([(b"mtime", b"9223372036854775807.999999999"),
                 (b"atime", b"-9223372036854775808"),
                 (b"ctime", b"9223372036854775808"),
                 (b"uid", b"2147483647"), (b"gid", b"4294967296"),
                 (b"SCHILY.ino", b"9223372036854775807"),
                 (b"SCHILY.nlink", b"0"), (b"comment", b"")]) +
            tar_file(b"limits", b"L") +
            pax([(b"GNU.sparse.size", b"1024"),
                 (b"GNU.sparse.numblocks", b"3"),
                 (b"GNU.sparse.name", b"edge-map"),
                 (b"GNU.sparse.map", b"0,1,1023,1,1024,0")]) +
            tar_file(b"GNUSparseFile.0/edge-map", b"AB") +
            tar_file(b"binary-limits", magic=GNU, uid=2 ** 55 - 1,
                     gid=-(2 ** 55), mtime=2 ** 63 - 1) + TAR_END)


@seed("tar.semantic__pax-size-conflict-hardlink-body-bad-checksum")
def _():
    return (pax([(b"size", b"600"), (b"path", b"pax-name")]) +
            tar_file(b"ustar-name", b"s" * 1024) +
            pax([(b"linkpath", b"pax-name")]) +
            tar_file(b"hardlink-with-body", b"h" * 300, kind=b"1",
                     link=b"other-name") +
            tar_file(b"dir-with-size/", b"d" * 40, kind=b"5") +
            tar_file(b"bad-checksum", b"still data", sum_delta=1) + TAR_END)


@seed("tar.malformed__pax-records-and-sparse-map-syntax")
def _():
    good = pax_record(b"uname", b"user")
    return (tar_file(b"PaxHeaders/a", good + b"12 nopairxx\n", kind=b"x") +
            tar_file(b"a", b"a") +
            pax([(b"GNU.sparse.size", b"100"),
                 (b"GNU.sparse.map", b"0,1,,x,5")]) +
            tar_file(b"b", b"b") +
            pax([(b"LIBARCHIVE.xattr.%zz", b"!!!*"),
                 (b"SCHILY.acl.access", b"user:::rwz,,bogus"),
                 (b"mtime", b"12.x4")]) +
            tar_file(b"c", b"c") +
            tar_file(b"PaxHeaders/d", good + b"9x path=d\n", kind=b"x") +
            tar_file(b"d", b"d", mode=b"89abc", kind=b"?") + TAR_END)


@seed("tar.truncated__inside-gnu-sparse-extension-header")
def _():
    segments = [(i * 1024, 100) for i in range(30)]
    whole = gnu_sparse(b"sparse-cut", segments, 40000)
    return tar_file(b"before", b"ok", magic=GNU) + whole[:512 + 512 + 70]


@seed("tar.oversized__sparse-map-count-and-8gib-body")
def _():
    body = b"999999\n0\n512\n4096\n512\n8192\n"
    return (pax([(b"GNU.sparse.major", b"1"), (b"GNU.sparse.minor", b"0"),
                 (b"GNU.sparse.name", b"huge"),
                 (b"GNU.sparse.realsize", b"8589934592")]) +
            tar_file(b"GNUSparseFile.0/huge", body, size=2 ** 33))


# --------------------------------------------------------------------- cpio

def newc(name, data=b"", mode=0o100644, ino=1, nlink=1, magic=b"070701",
         check=0, rdev=(0, 0), size=None):
    fields = (ino, mode, 1000, 1000, nlink, MTIME,
              len(data) if size is None else size,
              8, 1, rdev[0], rdev[1], len(name) + 1, check)
    head = magic + b"".join(b"%08X" % f for f in fields)
    return pad(head + name + b"\0", 4) + pad(data, 4)


def odc(name, data=b"", mode=0o100644, ino=1, uid=1000, gid=1000, nlink=1,
        mtime=MTIME, dev=1):
    head = b"070707" + b"".join(
        b"%06o" % f for f in (dev, ino, mode, uid, gid, nlink, 0))
    return (head + b"%011o%06o%011o" % (mtime, len(name) + 1, len(data)) +
            name + b"\0" + data)


def bincpio(name, data=b"", mode=0o100644, ino=1, order="<", nlink=1):
    words = (0o070707, 1, ino, mode, 1000, 1000, nlink, 0,
             MTIME >> 16, MTIME & 0xFFFF, len(name) + 1,
             len(data) >> 16, len(data) & 0xFFFF)
    return (struct.pack(order + "13H", *words) + pad(name + b"\0", 2) +
            pad(data, 2))


def afio_large(name, data=b"", size=None, ino=1):
    size = len(data) if size is None else size
    head = (b"070727" + b"%08x" % 1 + b"%016x" % ino + b"m" +
            b"%06o" % 0o100644 + b"%08x" % 1000 + b"%08x" % 1000 +
            b"%08x" % 1 + b"%08x" % 0 + b"%016x" % MTIME + b"n" +
            b"%04x" % (len(name) + 1) + b"0000" + b"0000" + b"s" +
            b"%016x" % size + b":")
    assert len(head) == 116
    return head + name + b"\0" + data


TRAILER = b"TRAILER!!!"


def rpm_header():
    store = struct.pack(">I", 1234)
    return (b"\x8e\xad\xe8\x01" + b"\0" * 4 +
            struct.pack(">II", 1, len(store)) +
            struct.pack(">IIII", 1000, 4, 0, 1) + store)


@seed("cpio.valid__rpm-xz-newc-hardlinks-symlink-device")
def _():
    archive = (newc(b"dir", mode=0o40755, ino=2, nlink=2) +
               newc(b"dir/first", ino=3, nlink=2) +
               newc(b"dir/second", b"shared data\n", ino=3, nlink=2) +
               newc(b"dir/link", b"second", mode=0o120777, ino=4) +
               newc(b"dir/tty", mode=0o20600, ino=5, rdev=(5, 1)) +
               newc(TRAILER, mode=0, ino=0))
    lead = (b"\xed\xab\xee\xdb\x03\x00" + struct.pack(">HH", 0, 1) +
            fit(b"sample-1.0-1", 66) + struct.pack(">HH", 1, 5) + b"\0" * 16)
    assert len(lead) == 96
    return (lead + pad(rpm_header(), 8) + rpm_header() +
            lzma.compress(pad(archive, 512), check=lzma.CHECK_CRC32))


@seed("cpio.valid__old-binary-little-endian-odd-padding")
def _():
    return (bincpio(b"d", mode=0o40755, ino=2, nlink=2) +
            bincpio(b"d/odd", b"12345", ino=3) +
            bincpio(b"d/even", b"123456", ino=4) +
            bincpio(b"d/sym", b"odd", mode=0o120777, ino=5) +
            bincpio(TRAILER, mode=0, ino=0))


@seed("cpio.boundary__odc-octal-maxima-empty-name")
def _():
    return (odc(b"max", b"m", ino=0o777777, uid=0o777777, gid=0o777777,
                nlink=0o777777, mtime=0o77777777777, dev=0o777777) +
            odc(b"zero", ino=0, uid=0, gid=0, nlink=0, mtime=0, dev=0) +
            odc(b"", b"empty name") +
            odc(b"empty-link", mode=0o120777, ino=9) +
            odc(b"n" * 1023, b"x", ino=10) +
            odc(TRAILER, mode=0, ino=0))


@seed("cpio.semantic__crc-format-wrong-sum-and-link-conflict")
def _():
    data = b"checksummed payload"
    return (newc(b"good", data, magic=b"070702", check=sum(data), ino=7, nlink=2) +
            newc(b"bad", data, magic=b"070702", check=sum(data) + 1, ino=8) +
            newc(b"good-again", b"different", magic=b"070702", check=1,
                 ino=7, nlink=2) +
            newc(b"dir-with-data", b"abcd", mode=0o40755,
                 magic=b"070702", check=0, ino=9) +
            newc(TRAILER, magic=b"070702", mode=0, ino=0))


@seed("cpio.malformed__newc-junk-resync-and-non-hex")
def _():
    bad = bytearray(newc(b"non-hex", b"data", ino=3))
    bad[14:22] = b"0000zz!4"
    return (newc(b"first", b"1234", ino=2) +
            b"junk070701junk 07070 garbage" +
            newc(b"after-junk", b"5678", ino=4) + bytes(bad) +
            newc(TRAILER, mode=0, ino=0))


@seed("cpio.truncated__old-binary-big-endian-in-data")
def _():
    return (bincpio(b"whole", b"complete", order=">", ino=2) +
            bincpio(b"partial", text(300), order=">", ino=3)[:120])


@seed("cpio.oversized__afio-large-file-size")
def _():
    return (afio_large(b"small", b"fits", ino=2 ** 40) +
            afio_large(b"huge", b"only a few bytes", size=2 ** 62))


# ----------------------------------------------------------------------- ar

def ar_member(name, data=b"", size=None, mode=0o100644, date=MTIME,
              magic=b"`\n"):
    size = len(data) if size is None else size
    head = (name.ljust(16) + (b"%d" % date).ljust(12) + b"1000".ljust(6) +
            b"1000".ljust(6) + (b"%o" % mode).ljust(8) +
            (b"%d" % size).ljust(10) + magic)
    assert len(head) == 60
    return head + pad(data, 2, b"\n")


AR = b"!<arch>\n"


@seed("ar.valid__gnu-symbol-table-and-long-names")
def _():
    n1 = b"a-very-long-object-file-name.o"
    n2 = b"another-quite-long-member-name.o"
    names = n1 + b"/\n" + n2 + b"/\n"
    symbols = b"main\0helper\0"
    table_len = 4 + 8 + len(symbols)
    first = 8 + 60 + table_len + table_len % 2 + 60 + len(names) + len(names) % 2
    m1 = ar_member(b"/0", b"object one")
    table = struct.pack(">III", 2, first, first + len(m1)) + symbols
    return (AR + ar_member(b"/", table, mode=0) + ar_member(b"//", names) +
            m1 + ar_member(b"/%d" % (len(n1) + 2), b"odd") +
            ar_member(b"short.o/", b"short object"))


@seed("ar.boundary__bsd-name-fills-member")
def _():
    name = b"bsd name with spaces"
    symdef = u32(8) + u32(0) + u32(100) + u32(2) + b"f\0"
    return (AR + ar_member(b"__.SYMDEF", symdef) +
            ar_member(b"#1/%d" % len(name), name) +
            ar_member(b"#1/1", b"xD") +
            ar_member(b"#1/0", b"no name") +
            ar_member(b"sixteen-chars-ok", b"", date=999999999999) +
            ar_member(b"one", b"1", mode=0o77777777))


@seed("ar.semantic__name-offset-outside-string-table")
def _():
    names = b"listed-long-member-name.o/\n"
    return (AR + ar_member(b"//", names) + ar_member(b"/0", b"fine") +
            ar_member(b"/5", b"offset inside a name") +
            ar_member(b"/9999", b"offset past the table"))


@seed("ar.malformed__bad-header-terminator")
def _():
    return (AR + ar_member(b"good.o/", b"good") +
            ar_member(b"bad.o/", b"bad!", magic=b"'\r") +
            ar_member(b"later.o/", b"later"))


@seed("ar.truncated__inside-gnu-string-table")
def _():
    names = b"first-long-member-name.o/\nsecond-long-member-name.o/\n"
    sym64 = struct.pack(">QQ", 1, 200) + b"symbol\0\0"
    return AR + ar_member(b"/SYM64/", sym64) + ar_member(b"//", names)[:90]


@seed("ar.oversized__bsd-member-and-maximum-size")
def _():
    return (AR + ar_member(b"#1/8", b"name.o\0\0data") +
            ar_member(b"#1/12", b"huge-name.o\0tiny", size=9999999999))


# -------------------------------------------------------------------- mtree

@seed("mtree.valid__nested-set-unset-escapes-digests")
def _():
    data = b"hello"
    h = {n: hashlib.new(n, data).hexdigest()
         for n in ("md5", "sha1", "sha256", "sha384", "sha512")}
    return ("#mtree v2.0\n"
            "# comment line\n"
            "/set type=file uid=1000 gid=1000 mode=0644 nlink=1 uname=user\n"
            ".               type=dir mode=0755 time=1700000000.0\n"
            "    with\\040space size=5 time=1700000000.123456789 \\\n"
            f"        md5digest={h['md5']} \\\n"
            f"        sha1digest={h['sha1']} \\\n"
            f"        sha256digest={h['sha256']}\n"
            f"    hashes size=5 sha384={h['sha384']} sha512={h['sha512']} "
            "rmd160=108f07b8382412612c048d07d13f814118445acd cksum=3287646509\n"
            "    sub type=dir mode=u=rwx,go=rx\n"
            "/unset uname mode\n"
            "        link type=link link=../with\\040space mode=0777\n"
            "        pipe type=fifo mode=0600 flags=nodump,uchg\n"
            "        sock type=socket mode=0600 optional\n"
            "    ..\n"
            "..\n").encode()


@seed("mtree.valid__netbsd-path-last-device-formats")
def _():
    return (b"type=dir mode=0755 uid=0 gid=0 ./dev\n"
            b"type=char mode=0666 device=linux,1,3 uid=0 ./dev/null\n"
            b"type=block mode=0660 device=netbsd,8,1 gid=5 ./dev/sd0\n"
            b"type=char mode=0600 device=freebsd,4,64 ./dev/tty\n"
            b"type=char mode=0600 device=0x1234 ./dev/raw\n"
            b"type=char mode=0600 device=bsdos,7,1,2 ./dev/unit\n"
            b"type=file mode=0644 size=12 time=1700000000.5 ./etc/motd\n"
            b"type=link mode=0777 link=motd ./etc/issue\n")


@seed("mtree.boundary__integer-limits-and-deep-nesting")
def _():
    out = ["#mtree",
           "max type=file size=9223372036854775807 time=9223372036854775807."
           "999999999 uid=9223372036854775807 mode=07777 nlink=4294967295",
           "over type=file size=9223372036854775808 time=9223372036854775808.0 "
           "gid=9223372036854775808 mode=010000",
           "min type=file size=0 time=-9223372036854775808.0 uid=0 mode=0 inode=0",
           "minus type=file size=-1 time=-1.1000000000 uid=-1"]
    out += ["d%d type=dir" % i for i in range(64)]
    out += ["leaf type=file size=1"] + [".."] * 65
    return ("\n".join(out) + "\n").encode()


@seed("mtree.semantic__duplicate-entries-conflicting-types")
def _():
    return (b"#mtree\n"
            b"./a type=file size=10 mode=0644 size=20\n"
            b"./a type=file uid=7 sha256=00ff\n"
            b"./b type=dir mode=0755\n"
            b"./b type=file size=3\n"
            b"./c type=file link=elsewhere device=linux,1,1\n"
            b"./d type=link size=99\n"
            b"./e type=file md5=d41d8cd98f00b204e9800998ecf8427e size=1 "
            b"md5=ffffffffffffffffffffffffffffffff\n"
            b"./f type=file contents=./missing-file nochange optional\n"
            b"..\n..\n")


@seed("mtree.malformed__bad-keywords-escapes-device")
def _():
    return (b"#mtree\n"
            b"/set type=file mode=0644\n"
            b"bad\\9escape\\ size=1\n"
            b"a type=gadget mode=rw-r--r--\n"
            b"b size= time=.5 uid=abc\n"
            b"c =value unknownkey=1 type\n"
            b"d type=char device=linux,1\n"
            b"e type=char device=martian,1,2,3,4\n"
            b"f md5=xyz sha1=0123\n"
            b"/unset nosuchkey\n"
            b"/bogus type=file\n"
            b"g type=file\n")


@seed("mtree.truncated__line-continuation-in-digest")
def _():
    return (b"#mtree\n/set type=file uid=0\n"
            b"whole size=1 mode=0644\n"
            b"cut size=2 \\\n    mode=0600 \\\n    sha256digest=2cf24dba5fb0a30e26e8")


@seed("mtree.oversized__huge-sizes-and-device-numbers")
def _():
    return (b"#mtree\n"
            b"./exa type=file size=99999999999999999999999999 mode=0644\n"
            b"./tera type=file size=0x7fffffffffff nlink=99999999999\n"
            b"./dev type=block device=linux,99999999999,99999999999\n"
            b"./ino type=file inode=99999999999999999999 "
            b"resdevice=native,4294967295,4294967295\n"
            b"./time type=file time=99999999999999999999.99999999999\n"
            b"./mode type=file mode=7777777777777777777777\n")


# --------------------------------------------------------------------- warc

def warc(kind, body=b"", uri=None, version=b"1.0", extra=(), length=None,
         date=b"2024-05-17T10:20:30Z", number=1):
    lines = [b"WARC/" + version, b"WARC-Type: " + kind]
    if uri is not None:
        lines.append(b"WARC-Target-URI: " + uri)
    if date is not None:
        lines.append(b"WARC-Date: " + date)
    lines.append(b"WARC-Record-ID: <urn:uuid:00000000-0000-4000-8000-%012d>"
                 % number)
    lines += list(extra)
    if length is not False:
        lines.append(b"Content-Length: %d"
                     % (len(body) if length is None else length))
    return b"\r\n".join(lines) + b"\r\n\r\n" + body + b"\r\n\r\n"


HTTP = (b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
        b"Content-Length: 5\r\n\r\nhello")


@seed("warc.valid__warcinfo-resource-response")
def _():
    return (warc(b"warcinfo", b"software: sample/1.0\r\nformat: WARC File "
                 b"Format 1.0\r\n",
                 extra=[b"Content-Type: application/warc-fields"]) +
            warc(b"resource", b"file contents\n", b"file:///srv/data/a.txt",
                 extra=[b"Content-Type: text/plain"], number=2) +
            warc(b"response", HTTP, b"http://example.com/dir/page.html",
                 extra=[b"Content-Type: application/http; msgtype=response"],
                 number=3))


@seed("warc.valid__gzip-members-v0-18-skipped-types")
def _():
    v = b"0.18"
    records = [
        warc(b"request", b"GET /x HTTP/1.0\r\n\r\n", b"http://example.com/x",
             version=v),
        warc(b"metadata", b"via: none\r\n", b"http://example.com/x",
             version=v, number=2),
        warc(b"resource", b"ftp body", b"ftp://example.com/pub/x.bin",
             version=v, number=3,
             extra=[b"Last-Modified: 2020-02-29T23:59:59Z"]),
        warc(b"revisit", b"", b"http://example.com/x", version=v, number=4),
        warc(b"conversion", b"converted", b"https://example.com/x.txt",
             version=v, number=5),
        warc(b"response", HTTP, b"https://example.com/y", version=v, number=6),
    ]
    return b"".join(gzip.compress(r, mtime=0) for r in records)


@seed("warc.boundary__zero-length-minimum-version-short-uris")
def _():
    v = b"0.12"
    return (warc(b"warcinfo", b"", version=v) +
            warc(b"resource", b"", b"file:///z", version=v, number=2) +
            warc(b"resource", b"1", b"file://o", version=v, number=3,
                 date=b"1970-01-01T00:00:00Z") +
            warc(b"response", b"r", b"http://example.com/", version=v, number=4) +
            warc(b"response", b"q", b"http://example.com", version=v, number=5) +
            warc(b"resource", b"last", b"file:///" + b"p" * 1500,
                 version=v, number=6, date=b"9999-12-31T23:59:59Z"))


@seed("warc.semantic__length-shorter-than-body")
def _():
    return (warc(b"resource", b"duplicate length", b"file:///dup",
                 extra=[b"Last-Modified: 2031-01-01T00:00:00Z",
                        b"WARC-Type: metadata"]) +
            warc(b"resource", b"this body is longer than announced",
                 b"file:///short", length=9, number=2) +
            warc(b"resource", b"unreachable?", b"file:///after", number=3))


@seed("warc.malformed__missing-content-length")
def _():
    return (warc(b"resource", b"good", b"file:///good") +
            warc(b"resource", b"no length", b"no-scheme uri with spaces",
                 length=False, number=2) +
            warc(b"resource", b"tail", b"file:///tail", number=3))


@seed("warc.truncated__inside-response-body")
def _():
    record = warc(b"response", HTTP + text(400), b"http://example.com/cut",
                  number=2)
    return warc(b"metadata", b"k: v\r\n") + record[:-300]


@seed("warc.oversized__content-length-int64-max")
def _():
    return (warc(b"resource", b"ok", b"file:///ok") +
            warc(b"resource", b"tiny", b"file:///huge",
                 length=2 ** 63 - 1, number=2))


# ---------------------------------------------------------------------- lha

def crc16(data):
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


def lzh_put_len(bits, n):
    if n < 7:
        bits.put(n, 3)
    else:
        bits.put(7, 3)
        for _ in range(n - 7):
            bits.put(1, 1)
        bits.put(0, 1)


def lzh_encode(data, pbit, window):
    """One static-Huffman block as used by -lh5-, -lh6- and -lh7-."""
    items = []
    for t in lz_parse(data, 0, len(data), 256, window):
        if isinstance(t, int):
            items.append((t, None, 0))
        else:
            off = t[1] - 1
            items.append((256 + t[0] - 3, off.bit_length(), off))
    clen = huff_lengths(Counter(c for c, _, _ in items), 510)
    count = max(i for i, n in enumerate(clen) if n) + 1
    ops = []
    i = 0
    while i < count:
        if clen[i]:
            ops.append((clen[i] + 2, 0, 0))
            i += 1
            continue
        run = 0
        while i + run < count and clen[i + run] == 0:
            run += 1
        if run < 3 or run == 19:
            run = 1
            ops.append((0, 0, 0))
        elif run < 19:
            ops.append((1, run - 3, 4))
        else:
            ops.append((2, run - 20, 9))
        i += run
    tlen = huff_lengths(Counter(o[0] for o in ops), 19, 8)
    tcode = huff_codes(tlen)
    bits = Bits()
    bits.put(len(items), 16)
    bits.put(19, 5)
    for i, n in enumerate(tlen):
        lzh_put_len(bits, n)
        if i == 2:
            bits.put(0, 2)
    bits.put(count, 9)
    for sym, extra, width in ops:
        bits.put(*tcode[sym])
        bits.put(extra, width)
    pfreq = Counter(p for _, p, _ in items if p is not None)
    pcode = {}
    if pfreq:
        plen = huff_lengths(pfreq, max(2, max(pfreq) + 1), 8)
        pcode = huff_codes(plen)
        bits.put(len(plen), pbit)
        for n in plen:
            lzh_put_len(bits, n)
    else:
        bits.put(0, pbit)
        bits.put(0, pbit)
    ccode = huff_codes(clen)
    for c, p, off in items:
        bits.put(*ccode[c])
        if p is not None:
            bits.put(*pcode[p])
            if p > 1:
                bits.put(off, p - 1)
    return bits.take(8)


DOS_DATE = (2024 - 1980) << 9 | 5 << 5 | 17
DOS_TIME = 10 << 11 | 20 << 5 | 15


def lha0(name, method, comp, raw, unix=True):
    body = (method + u32(len(comp)) + u32(len(raw)) + u16(DOS_TIME) +
            u16(DOS_DATE) + b"\x20\0" + u8(len(name)) + name + u16(crc16(raw)))
    if unix:
        body += (b"U\0" + u32(MTIME) + u16(0o100644) + u16(1000) + u16(1000))
    return u8(len(body)) + u8(sum(body) & 255) + body + comp


def lha_chain(exts, width):
    """Returns (first size, chain bytes) of an extension header list."""
    pack = u16 if width == 2 else u32
    sizes = [len(d) + 1 + width for _, d in exts] + [0]
    chain = b"".join(u8(t) + d + pack(sizes[i + 1])
                     for i, (t, d) in enumerate(exts))
    return pack(sizes[0]), chain


def lha1(name, method, comp, raw, exts=(), crc=None, sum_delta=0, size=None):
    first, chain = lha_chain(list(exts), 2)
    body = (method + u32(len(chain) + len(comp)) +
            u32(len(raw) if size is None else size) + u16(DOS_TIME) +
            u16(DOS_DATE) + b"\x20\1" + u8(len(name)) + name +
            u16(crc16(raw) if crc is None else crc) + b"U" + first)
    return (u8(len(body)) + u8((sum(body) + sum_delta) & 255) + body + chain +
            comp)


def lha23(level, method, comp, raw, exts=(), size=None, comp_size=None):
    width = 2 if level == 2 else 4
    first, chain = lha_chain([(0, b"\0\0")] + list(exts), width)
    mid = (method + u32(len(comp) if comp_size is None else comp_size) +
           u32(len(raw) if size is None else size) + u32(MTIME) + b"\x20" +
           u8(level) + u16(crc16(raw)) + b"U")
    if level == 2:
        total = 26 + len(chain)
        if total & 255 == 0:
            chain += b"\0"
            total += 1
        head = bytearray(u16(total) + mid + first + chain)
        at = 27
    else:
        head = bytearray(u16(4) + mid + u32(32 + len(chain)) + first + chain)
        at = 33
    head[at:at + 2] = u16(crc16(head))
    return bytes(head) + comp


@seed("lha.valid__level0-stored-level1-lh5")
def _():
    raw = text(900)
    stored = b"stored data"
    return (lha0(b"dir\\stored.txt", b"-lh0-", stored, stored) +
            lha1(b"packed.txt", b"-lh5-", lzh_encode(raw, 4, 8192), raw,
                 [(0x02, b"sub\xffdir\xff"), (0x50, u16(0o100600)),
                  (0x51, u16(1000) + u16(1000)), (0x54, u32(MTIME))]) + b"\0")


@seed("lha.valid__level2-lh7-directory-symlink-extensions")
def _():
    raw = text(1500) + bytes(range(256)) + text(600)
    ft = (MTIME + 11644473600) * 10000000
    return (lha23(2, b"-lhd-", b"", b"",
                  [(0x02, b"top\xffinner\xff"), (0x50, u16(0o40755))]) +
            lha23(2, b"-lhd-", b"", b"",
                  [(0x01, b"link|target.bin"), (0x02, b"top\xff"),
                   (0x50, u16(0o120777))]) +
            lha23(2, b"-lh7-", lzh_encode(raw, 5, 65536), raw,
                  [(0x01, b"target.bin"), (0x02, b"top\xff"),
                   (0x40, u16(0x21)),
                   (0x41, u64(ft) + u64(ft + 10) + u64(ft + 20)),
                   (0x46, u32(65001)), (0x52, b"user"), (0x53, b"user")]) +
            b"\0")


@seed("lha.boundary__level3-empty-one-byte-and-longest-level0-name")
def _():
    return (lha23(3, b"-lh0-", b"", b"", [(0x01, b"empty")]) +
            lha23(3, b"-lh6-", lzh_encode(b"A", 5, 32768), b"A",
                  [(0x01, b"one"), (0x42, u64(len(lzh_encode(b"A", 5, 32768))) +
                                    u64(1)), (0x39, b"")]) +
            lha0(b"n" * 233, b"-lh0-", b"x", b"x", unix=False) + b"\0")


@seed("lha.semantic__level1-bad-checksums-and-size")
def _():
    raw = text(300)
    comp = lzh_encode(raw, 4, 8192)
    return (lha1(b"bad-crc", b"-lh5-", comp, raw, crc=0x1234) +
            lha1(b"bad-size", b"-lh5-", comp, raw, size=100) +
            lha1(b"bad-sum", b"-lh0-", b"abc", b"abc", sum_delta=1,
                 exts=[(0x01, b"renamed"), (0x01, b"renamed-twice")]) + b"\0")


@seed("lha.malformed__lh5-oversubscribed-huffman-table")
def _():
    bits = Bits()
    bits.put(50, 16)
    bits.put(5, 5)
    for i in range(5):
        bits.put(1, 3)
        if i == 2:
            bits.put(0, 2)
    bits.put(300, 9)
    for i in range(20):
        bits.put(0x5A5A + i, 16)
    raw = text(50)
    return (lha23(2, b"-lh0-", b"ok", b"ok", [(0x01, b"ok")]) +
            lha23(2, b"-lh5-", bits.take(8), raw, [(0x01, b"broken")]) + b"\0")


@seed("lha.truncated__inside-lh6-data")
def _():
    raw = text(1200)
    comp = lzh_encode(raw, 5, 32768)
    whole = lha23(2, b"-lh6-", comp, raw, [(0x01, b"cut.txt")])
    return whole[:len(whole) - len(comp) // 2]


@seed("lha.oversized__level2-64bit-size-extension")
def _():
    raw = text(200)
    comp = lzh_encode(raw, 4, 8192)
    return lha23(2, b"-lh5-", comp, raw,
                 [(0x01, b"huge.bin"), (0x42, u64(2 ** 62) + u64(2 ** 62))],
                 size=0xFFFFFFFF, comp_size=0xFFFFFFFF)


# ---------------------------------------------------------------------- cab

class Lzx:
    """Small LZX encoder for a single CFDATA frame (at most 32 KiB)."""

    def __init__(self, data, wbits, translation=None):
        slots = {15: 30, 16: 32, 17: 34, 18: 36, 19: 38, 20: 42, 21: 50}[wbits]
        self.data = data
        self.pos = 0
        self.window = (1 << wbits) - 3
        self.foot = [0 if s < 4 else min(17, s // 2 - 1) for s in range(slots)]
        self.base = []
        total = 0
        for f in self.foot:
            self.base.append(total)
            total += 1 << f
        self.main = [0] * (256 + 8 * slots)
        self.length = [0] * 249
        self.r = [1, 1, 1]
        self.bits = Bits()
        self.out = bytearray()
        if translation is None:
            self.bits.put(0, 1)
        else:
            self.bits.put(1, 1)
            self.bits.put(translation, 32)

    def flush(self):
        raw = self.bits.take(16)
        for i in range(0, len(raw), 2):
            self.out += bytes((raw[i + 1], raw[i]))

    def finish(self):
        self.flush()
        return bytes(self.out)

    def stored(self, size):
        self.bits.put(3, 3)
        self.bits.put(size, 24)
        if self.bits.n % 16 == 0:
            self.bits.put(0, 16)
        self.flush()
        self.out += b"".join(u32(r) for r in self.r)
        self.out += pad(self.data[self.pos:self.pos + size], 2)
        self.pos += size
        return self

    def put_lengths(self, old, new):
        ops = []
        i = 0
        while i < len(new):
            run = 0
            while i + run < len(new) and new[i + run] == 0 and run < 51:
                run += 1
            if run >= 20:
                ops.append((18, run - 20, 5))
                i += run
            elif run >= 4:
                ops.append((17, run - 4, 4))
                i += run
            else:
                ops.append(((old[i] - new[i]) % 17, 0, 0))
                i += 1
        lens = huff_lengths(Counter(o[0] for o in ops), 20, 10)
        code = huff_codes(lens)
        for n in lens:
            self.bits.put(n, 4)
        for sym, extra, width in ops:
            self.bits.put(*code[sym])
            self.bits.put(extra, width)

    def block(self, size, aligned=False):
        end = self.pos + size
        items = []
        r = self.r
        for t in lz_parse(self.data, self.pos, end, 257, self.window):
            if isinstance(t, int):
                items.append((t, None, 0, 0))
                continue
            length, dist = t
            if dist in r:
                slot = r.index(dist)
                r[0], r[slot] = r[slot], r[0]
                value = 0
            else:
                slot = max(s for s, b in enumerate(self.base) if b <= dist + 2)
                value = dist + 2 - self.base[slot]
                r[:] = [dist, r[0], r[1]]
            head = min(length - 2, 7)
            items.append((256 + slot * 8 + head,
                          length - 9 if head == 7 else None,
                          self.foot[slot], value))
        main = huff_lengths(Counter(i[0] for i in items), len(self.main))
        length = huff_lengths(Counter(i[1] for i in items if i[1] is not None),
                              249)
        self.bits.put(2 if aligned else 1, 3)
        self.bits.put(size, 24)
        acode = {}
        if aligned:
            alen = huff_lengths(Counter(i[3] & 7 for i in items if i[2] >= 3),
                                8, 7)
            acode = huff_codes(alen)
            for n in alen:
                self.bits.put(n, 3)
        self.put_lengths(self.main[:256], main[:256])
        self.put_lengths(self.main[256:], main[256:])
        self.put_lengths(self.length, length)
        self.main, self.length = main, length
        mcode, lcode = huff_codes(main), huff_codes(length)
        for sym, lsym, foot, value in items:
            self.bits.put(*mcode[sym])
            if lsym is not None:
                self.bits.put(*lcode[lsym])
            if aligned and foot >= 3:
                self.bits.put(value >> 3, foot - 3)
                self.bits.put(*acode[value & 7])
            else:
                self.bits.put(value, foot)
        self.pos = end
        return self


def cab_sum(data, value=0):
    whole = len(data) // 4 * 4
    for (word,) in struct.iter_unpack("<I", data[:whole]):
        value ^= word
    return value ^ int.from_bytes(data[whole:], "big")


def mszip(data):
    blocks = []
    for i in range(0, len(data), 32768):
        chunk = data[i:i + 32768]
        if i:
            c = zlib.compressobj(9, zlib.DEFLATED, -15, 8, 0,
                                 zdict=data[i - 32768:i])
        else:
            c = zlib.compressobj(9, zlib.DEFLATED, -15)
        blocks.append((b"CK" + c.compress(chunk) + c.flush(), len(chunk)))
    return blocks


def cab(folders, files, flags=0, reserve=None, names=b"", counts=None,
        sum_xor=0):
    """folders: [(type, [(data, unpacked size)])];
    files: [(name, size, offset, folder, attributes)]."""
    hres, fres, dres = reserve or (b"", b"", b"")
    optional = b""
    if reserve:
        flags |= 4
        optional = u16(len(hres)) + u8(len(fres)) + u8(len(dres)) + hres
    optional += names
    entries = b"".join(
        u32(size) + u32(off) + u16(folder) + u16(DOS_DATE) + u16(DOS_TIME) +
        u16(attr) + name + b"\0" for name, size, off, folder, attr in files)
    files_at = 36 + len(optional) + (8 + len(fres)) * len(folders)
    position = files_at + len(entries)
    table = b""
    body = b""
    for index, (kind, blocks) in enumerate(folders):
        count = counts[index] if counts else len(blocks)
        table += u32(position + len(body)) + u16(count) + u16(kind) + fres
        for data, size in blocks:
            head = u16(len(data)) + u16(size) + dres
            body += u32(cab_sum(head, cab_sum(data)) ^ sum_xor) + head + data
    return (b"MSCF" + u32(0) + u32(position + len(body)) + u32(0) +
            u32(files_at) + u32(0) + b"\x03\x01" + u16(len(folders)) +
            u16(len(files)) + u16(flags) + u16(0x1234) + u16(0) + optional +
            table + entries + body)


def lzx_type(wbits):
    return 3 | wbits << 8


@seed("cab.valid__stored-reserve-areas-utf8-name")
def _():
    data = b"first file\nsecond file\nthird"
    return cab([(0, [(data, len(data))])],
               [(b"dir\\first.txt", 11, 0, 0, 0x20),
                ("dir\\zw\u00f6lf.txt".encode(), 12, 11, 0, 0xA0),
                (b"read-only.txt", 5, 23, 0, 0x01)],
               reserve=(b"header reserve!!", b"fold", b"datares"))


@seed("cab.valid__mszip-two-blocks-shared-history")
def _():
    line = text(700)
    data = (line * 50)[:32768 + 1500]
    return cab([(1, mszip(data))],
               [(b"a.txt", 20000, 0, 0, 0x20),
                (b"across-blocks.txt", 13000, 20000, 0, 0x20),
                (b"c.txt", len(data) - 33000, 33000, 0, 0x27)])


@seed("cab.valid__lzx15-verbatim-aligned-e8-translation")
def _():
    code = b"".join(b"\x55\x8b\xec\xe8" + u32(0x100 + i * 16) + b"\xc3\x90"
                    for i in range(60))
    data = text(1100) + code + text(1300)
    z = Lzx(data, 15, translation=0x10000)
    z.block(1500).block(len(data) - 1500, aligned=True)
    return cab([(lzx_type(15), [(z.finish(), len(data))])],
               [(b"code.exe", 1700, 0, 0, 0x20),
                (b"tail.txt", len(data) - 1700, 1700, 0, 0x20)])


@seed("cab.valid__mixed-folders-lzx21-uncompressed-block")
def _():
    data = text(600) + bytes(range(255)) + text(400)
    z = Lzx(data, 21)
    z.block(600).stored(255).block(400)
    small = text(500)
    return cab([(0, [(b"plain", 5)]), (1, mszip(small)),
                (lzx_type(21), [(z.finish(), len(data))])],
               [(b"plain.txt", 5, 0, 0, 0x20),
                (b"zip.txt", 500, 0, 1, 0x20),
                (b"lzx.bin", len(data), 0, 2, 0x20)])


@seed("cab.boundary__mszip-full-32k-block-edge-file-sizes")
def _():
    data = (text(500) * 70)[:32768]
    return cab([(1, mszip(data))],
               [(b"empty", 0, 0, 0, 0x20), (b"one", 1, 0, 0, 0x20),
                (b"n" * 255, 32766, 1, 0, 0x20),
                (b"last", 1, 32767, 0, 0x20),
                (b"empty-at-end", 0, 32768, 0, 0x20)])


@seed("cab.boundary__continued-folder-indexes")
def _():
    a, b = text(64), text(80)
    names = b"prev.cab\0Disk 1\0next.cab\0Disk 3\0"
    return cab([(0, [(a, 64)]), (0, [(b, 80)])],
               [(b"from-prev", 32, 0, 0xFFFD, 0x20),
                (b"middle", 32, 32, 0, 0x20),
                (b"last-folder", 40, 0, 1, 0x20),
                (b"to-next", 40, 40, 0xFFFE, 0x20)],
               flags=3, names=names)


@seed("cab.semantic__bad-checksum-file-past-folder-data")
def _():
    data = text(400)
    z = Lzx(data, 16).block(400)
    return cab([(lzx_type(16), [(z.finish(), 400)])],
               [(b"inside", 100, 0, 0, 0x20),
                (b"overlap", 200, 50, 0, 0x20),
                (b"past-end", 5000, 300, 0, 0x20)], sum_xor=0x01010101)


@seed("cab.malformed__lzx-illegal-block-type")
def _():
    bits = Bits()
    bits.put(0, 1)
    bits.put(7, 3)
    bits.put(100, 24)
    bits.put(0x123456789ABCDEF, 64)
    raw = bits.take(16)
    stream = b"".join(raw[i:i + 2][::-1] for i in range(0, len(raw), 2))
    return cab([(0, [(b"good", 4)]), (lzx_type(18), [(stream, 100)])],
               [(b"good.txt", 4, 0, 0, 0x20),
                (b"broken.bin", 100, 0, 1, 0x20)])


@seed("cab.truncated__inside-mszip-deflate-data")
def _():
    data = b"".join(hashlib.sha256(b"%d" % i).hexdigest().encode()
                    for i in range(20))
    whole = cab([(1, mszip(data))], [(b"cut.txt", len(data), 0, 0, 0x20)])
    return whole[:-300]


@seed("cab.oversized__65535-blocks-and-2gib-file")
def _():
    data = (text(300) * 120)[:32768]
    z = Lzx(data, 17).block(32768)
    return cab([(lzx_type(17), [(z.finish(), 32768)])],
               [(b"huge.bin", 0x7FFF8000, 0, 0, 0x20)], counts=[0xFFFF])


def main():
    if len(sys.argv) != 2:
        print("usage: generate_seeds.py OUTPUT_DIRECTORY", file=sys.stderr)
        return 2
    written = 0
    for name, build in SEEDS:
        try:
            data = build()
            if len(data) >= 65536:
                raise ValueError("seed is too large: %d bytes" % len(data))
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