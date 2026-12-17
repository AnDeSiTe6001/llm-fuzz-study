```python
#!/usr/bin/env python3
"""Generate deterministic libarchive fuzzing seeds into the directory sys.argv[1]."""
import base64
import bz2
import hashlib
import heapq
import os
import struct
import sys
import zlib

SEEDS = []
MTIME = 1704164646  # 2024-01-02 03:04:06 UTC
DOS_DATE = ((2024 - 1980) << 9) | (1 << 5) | 2
DOS_TIME = (3 << 11) | (4 << 5) | 3
TEXT = b"".join(
    b"line %d: the quick brown fox jumps over the lazy dog; value=%d\n" % (i, i * i * 37)
    for i in range(12)
)


def seed(name):
    def register(fn):
        SEEDS.append((name, fn))
        return fn
    return register


def pad(data, n, fill=b"\0"):
    return data + fill * (-len(data) % n)


# ------------------------------------------------------------------ bits/LZ
class Bits:
    """MSB-first bit writer."""

    def __init__(self):
        self.parts = []
        self.count = 0

    def put(self, value, n):
        if n:
            self.parts.append(format(value, "0%db" % n))
            self.count += n

    def align(self, n):
        self.put(0, -self.count % n)

    def to_bytes(self):
        self.align(8)
        s = "".join(self.parts)
        return int(s, 2).to_bytes(len(s) // 8, "big") if s else b""

    def to_words(self):
        """16-bit little-endian words, as LZX wants them."""
        self.align(16)
        raw = bytearray(self.to_bytes())
        raw[0::2], raw[1::2] = raw[1::2], raw[0::2]
        return bytes(raw)


def huff_lengths(freq, nsyms):
    """Complete Huffman code lengths; freq needs at least two symbols."""
    heap = [(f, s, [s]) for s, f in sorted(freq.items()) if f > 0]
    heapq.heapify(heap)
    lens = [0] * nsyms
    while len(heap) > 1:
        fa, sa, la = heapq.heappop(heap)
        fb, sb, lb = heapq.heappop(heap)
        for s in la + lb:
            lens[s] += 1
        heapq.heappush(heap, (fa + fb, min(sa, sb), la + lb))
    return lens


def canonical(lens):
    codes = {}
    code = 0
    for n in range(1, 17):
        for s, l in enumerate(lens):
            if l == n:
                codes[s] = (code, n)
                code += 1
        code <<= 1
    return codes


def count(items):
    freq = {}
    for i in items:
        freq[i] = freq.get(i, 0) + 1
    return freq


def lz77(data, start, maxlen, maxdist):
    """Greedy parser: yields literals (int) or (distance, length)."""
    last = {}
    out = []
    for j in range(max(0, start)):
        last[data[j:j + 3]] = j
    i = start
    while i < len(data):
        key = data[i:i + 3]
        j = last.get(key, -1) if len(key) == 3 else -1
        n = 0
        if j >= 0 and i - j <= maxdist:
            while n < maxlen and i + n < len(data) and data[j + n] == data[i + n]:
                n += 1
        if n >= 3:
            out.append((i - j, n))
        else:
            out.append(data[i])
            n = 1
        for k in range(i, i + n):
            last[data[k:k + 3]] = k
        i += n
    return out


# ---------------------------------------------------------------------- tar
def octal(value, width):
    return ("%0*o" % (width - 1, value)).encode() + b"\0"


def base256(value, width):
    raw = bytearray((value % (1 << (8 * width))).to_bytes(width, "big"))
    raw[0] |= 0x80
    return bytes(raw)


def tar_header(name, size=0, typ=b"0", mode=0o644, uid=1000, gid=1000,
               mtime=MTIME, link=b"", fmt="ustar", prefix=b"", major=0,
               minor=0, raw=None, bad=0):
    h = bytearray(512)

    def put(off, val):
        h[off:off + len(val)] = val

    put(0, name[:100])
    put(100, octal(mode, 8))
    put(108, octal(uid, 8))
    put(116, octal(gid, 8))
    put(124, octal(size, 12))
    put(136, octal(mtime, 12))
    put(156, typ)
    put(157, link[:100])
    if fmt != "v7":
        put(257, b"ustar\x0000" if fmt == "ustar" else b"ustar  \0")
        put(265, b"user")
        put(297, b"group")
        put(329, octal(major, 8))
        put(337, octal(minor, 8))
        put(345, prefix[:155])
    for off, val in (raw or {}).items():
        put(off, val)
    put(148, b" " * 8)
    put(148, ("%06o" % (sum(h) + bad)).encode() + b"\0 ")
    return bytes(h)


def tar_entry(name, data=b"", typ=b"0", size=None, **kw):
    return tar_header(name, len(data) if size is None else size, typ, **kw) + pad(data, 512)


TAR_END = b"\0" * 1024


def pax_record(key, value):
    body = b" " + key + b"=" + value + b"\n"
    n = len(body)
    while n != len(body) + len(str(n)):
        n = len(body) + len(str(n))
    return str(n).encode() + body


def pax(records, typ=b"x"):
    body = b"".join(pax_record(k, v) for k, v in records)
    return tar_entry(b"PaxHeaders/entry", body, typ)


def gnu_sparse(name):
    def seg(off, n):
        return octal(off, 12) + octal(n, 12)
    main = b"".join(seg(i * 1024, 3) for i in range(4))
    raw = {345: octal(MTIME, 12), 357: octal(MTIME, 12), 386: main,
           482: b"\1", 483: octal(8192, 12)}
    ext = (seg(4096, 3) + seg(8192, 0)).ljust(512, b"\0")
    return (tar_header(name, 15, b"S", fmt="gnu", raw=raw) + ext
            + pad(b"abcdefghijklmno", 512))


@seed("tar.valid__ustar-prefix-all-types")
def _():
    return (tar_entry(b"file.txt", b"hello\n", prefix=b"some/prefix/dir")
            + tar_entry(b"hard", typ=b"1", link=b"some/prefix/dir/file.txt")
            + tar_entry(b"sym", typ=b"2", link=b"file.txt", mode=0o777)
            + tar_entry(b"chr", typ=b"3", major=1, minor=3)
            + tar_entry(b"blk", typ=b"4", major=8, minor=1)
            + tar_entry(b"dir/", typ=b"5", mode=0o755)
            + tar_entry(b"fifo", typ=b"6")
            + tar_entry(b"contig", b"contiguous", typ=b"7") + TAR_END)


@seed("tar.valid__gnu-longname-longlink-sparse-ext")
def _():
    name = b"long/" + b"n" * 130
    link = b"target/" + b"t" * 120
    return (tar_entry(b"volume-label", typ=b"V", fmt="gnu")
            + tar_entry(b"././@LongLink", link + b"\0", b"K", fmt="gnu")
            + tar_entry(b"././@LongLink", name + b"\0", b"L", fmt="gnu")
            + tar_entry(name, typ=b"2", link=link, fmt="gnu")
            + gnu_sparse(b"sparse.bin")
            + tar_entry(b"dumpdir/", b"Yfile\0Nother\0\0", b"D", fmt="gnu")
            + TAR_END)


@seed("tar.valid__pax-sparse10-xattr-acl")
def _():
    sparse_map = pad(b"2\n0\n5\n4096\n6\n", 512)
    return (pax([(b"comment", b"global"), (b"gname", b"group")], b"g")
            + pax([
                (b"path", "caf\u00e9/\u65e5\u672c.txt".encode()),
                (b"mtime", b"1704164646.123456789"),
                (b"atime", b"1704164647.5"),
                (b"ctime", b"-1.25"),
                (b"LIBARCHIVE.creationtime", b"1600000000.000000001"),
                (b"uid", b"3000000"), (b"gid", b"3000001"), (b"uname", b"user"),
                (b"SCHILY.dev", b"2049"), (b"SCHILY.ino", b"1234567"),
                (b"SCHILY.nlink", b"1"), (b"SCHILY.fflags", b"nodump,uappnd"),
                (b"SCHILY.acl.access",
                 b"user::rw-,user:user:r--:502,group::r--,mask::r--,other::r--"),
                (b"SCHILY.acl.default", b"user::rwx,group::r-x,other::---"),
                (b"SCHILY.xattr.user.raw", b"\0\1\2bin"),
                (b"LIBARCHIVE.xattr.user.b64", base64.b64encode(b"xattr value").rstrip(b"=")),
                (b"RHT.security.selinux", b"system_u:object_r:etc_t:s0"),
            ])
            + tar_entry(b"short.txt", b"pax data")
            + pax([(b"GNU.sparse.major", b"1"), (b"GNU.sparse.minor", b"0"),
                   (b"GNU.sparse.name", b"real-sparse-name"),
                   (b"GNU.sparse.realsize", b"4102")])
            + tar_entry(b"GNUSparseFile.0/x", sparse_map + b"HELLOworld!")
            + pax([(b"hdrcharset", b"BINARY"), (b"path", b"raw-\xff\xfe-name"),
                   (b"linkpath", b"raw-\x80-link")])
            + tar_entry(b"link", typ=b"2", link=b"x") + TAR_END)


@seed("tar.valid__concatenated-v7-macmeta-solaris-acl")
def _():
    rsrc = b"resource fork"
    apple = (struct.pack(">II16xH", 0x00051607, 0x00020000, 2)
             + struct.pack(">III", 9, 50, 32) + struct.pack(">III", 2, 82, len(rsrc))
             + b"TEXTttxt" + b"\0" * 24 + rsrc)
    posix = b"1000004\0user::rw-,group::r--,mask:r--,other:r--\0"
    nfs4 = (b"3000003\0owner@:rw-p--aARWcCos:-------:allow,"
            b"group@:r-----a-R-c--s:-------:allow,"
            b"everyone@:r-----a-R-c--s:fd-----:deny\0")
    return (tar_entry(b"old-v7", b"v7 data", typ=b"\0", fmt="v7")
            + tar_entry(b"old-dir/", typ=b"\0", fmt="v7", mode=0o755) + TAR_END
            + tar_entry(b"d/._mac.txt", apple) + tar_entry(b"d/mac.txt", b"mac data")
            + tar_entry(b"acl", posix, b"A") + tar_entry(b"posix-acl", b"1")
            + tar_entry(b"acl", nfs4, b"A") + tar_entry(b"nfs4-acl", b"2") + TAR_END)


@seed("tar.boundary__base256-limits-block-sizes")
def _():
    out = b""
    times = [2**63 - 1, -2**63, -1, 2**63, 0]
    ids = [0, 2**31 - 1, 2**31, 2**32 - 1, 2**32]
    for size, t, ident in zip([0, 1, 511, 512, 513], times, ids):
        out += tar_entry(b"size-%d" % size, b"z" * size, fmt="gnu", raw={
            108: base256(ident, 8), 116: base256(ident, 8),
            124: base256(size, 12), 136: base256(t, 12)})
    return out + TAR_END


@seed("tar.boundary__pax-sparse00-sparse01-edges")
def _():
    return (pax([(b"GNU.sparse.size", b"1024"), (b"GNU.sparse.numblocks", b"4"),
                 (b"GNU.sparse.name", b"s" * 100),
                 (b"GNU.sparse.map", b"0,1,511,1,512,0,1023,1"),
                 (b"comment", b"c" * 88)])
            + tar_entry(b"map01", b"abc")
            + pax([(b"GNU.sparse.size", b"513"), (b"GNU.sparse.numblocks", b"2"),
                   (b"GNU.sparse.offset", b"0"), (b"GNU.sparse.numbytes", b"0"),
                   (b"GNU.sparse.offset", b"512"), (b"GNU.sparse.numbytes", b"1"),
                   (b"comment", b"")])
            + tar_entry(b"map00", b"Z")
            + pax([(b"path", b"p" * 256), (b"mtime", b"9223372036854775807.999999999"),
                   (b"uid", b"0")])
            + tar_entry(b"long", b"") + TAR_END)


@seed("tar.semantic__size-conflict-hardlink-body-badsum")
def _():
    return (tar_entry(b"ok", b"fine")
            + pax([(b"size", b"5"), (b"path", b"first"), (b"path", b"second"),
                   (b"SCHILY.realsize", b"77")])
            + tar_entry(b"third", b"12345", size=1000)
            + tar_entry(b"hard", b"hardlink body", typ=b"1", link=b"ok")
            + tar_entry(b"dir-with-data/", b"data", typ=b"5")
            + tar_entry(b"badsum", b"data", bad=1) + TAR_END)


@seed("tar.malformed__pax-bad-values-and-record-length")
def _():
    first = [(b"mtime", b"12x.9y"), (b"LIBARCHIVE.xattr.bad%zz", b"!!*not base64*"),
             (b"SCHILY.acl.access", b"user:::rwz,bogus,,mask"),
             (b"path", b"bad-utf8-\xc3\x28")]
    broken = pax_record(b"uid", b"12") + b"9 no-equals\n" + b"999 path=x\n" + b"abc k=v\n"
    return (tar_entry(b"ok", b"fine") + pax(first) + tar_entry(b"a", b"A")
            + pax([(b"GNU.sparse.map", b"0,1,x,,5"), (b"GNU.sparse.size", b"10")])
            + tar_entry(b"b", b"B") + tar_entry(b"PaxHeaders/c", broken, b"x")
            + tar_entry(b"c", b"C", raw={124: b"00000000z9 \0"}) + TAR_END)


@seed("tar.truncated__inside-gnu-sparse-extension")
def _():
    return (tar_entry(b"before", b"complete entry", fmt="gnu")
            + gnu_sparse(b"cut.bin")[:512 + 30])


@seed("tar.oversized__sparse10-huge-map-count")
def _():
    sparse_map = pad(b"9999999\n0\n4611686018427387904\n4611686018427387905\n1\n", 512)
    return (tar_entry(b"ok", b"fine")
            + pax([(b"GNU.sparse.major", b"1"), (b"GNU.sparse.minor", b"0"),
                   (b"GNU.sparse.name", b"huge"),
                   (b"GNU.sparse.realsize", b"9223372036854775807")])
            + tar_entry(b"x", sparse_map + b"tiny", size=0o77777777777))


# --------------------------------------------------------------------- cpio
def newc(name, data=b"", mode=0o100644, ino=1, nlink=1, crc=False, check=None,
         size=None, rdev=(0, 0)):
    if check is None:
        check = sum(data) & 0xFFFFFFFF if crc else 0
    fields = [ino, mode, 1000, 1000, nlink, MTIME,
              len(data) if size is None else size, 8, 1, rdev[0], rdev[1],
              len(name) + 1, check]
    head = (b"070702" if crc else b"070701") + b"".join(b"%08X" % f for f in fields)
    return pad(head + name + b"\0", 4) + pad(data, 4)


def odc(name, data=b"", mode=0o100644, ino=1, nlink=1):
    head = "070707%06o%06o%06o%06o%06o%06o%06o%011o%06o%011o" % (
        1, ino, mode, 1000, 1000, nlink, 0, MTIME, len(name) + 1, len(data))
    return head.encode() + name + b"\0" + data


def oldbin(name, data=b"", mode=0o100644, ino=1, nlink=1, mtime=MTIME, order="<"):
    n = len(data)
    head = struct.pack(order + "13H", 0o70707, 1, ino, mode, 1000, 1000, nlink, 0,
                       mtime >> 16, mtime & 0xFFFF, len(name) + 1, n >> 16, n & 0xFFFF)
    return head + pad(name + b"\0", 2) + pad(data, 2)


def afio(name, data=b"", size=None, ino=1):
    head = "070727%08x%016xm%06o%08x%08x%08x%08x%016xn%04x%04x%04xs%016x:" % (
        1, ino, 0o100644, 1000, 1000, 1, 0, MTIME, len(name) + 1, 0, 0,
        len(data) if size is None else size)
    return head.encode() + name + b"\0" + data


def gzip_member(data, fancy=False):
    flags = 0x1E if fancy else 0
    head = b"\x1f\x8b\x08" + bytes([flags]) + struct.pack("<I", MTIME) + b"\x02\x03"
    if fancy:
        extra = b"AB\x04\0test"
        head += struct.pack("<H", len(extra)) + extra + b"name.bin\0" + b"comment\0"
        head += struct.pack("<H", zlib.crc32(head) & 0xFFFF)
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    body = c.compress(data) + c.flush()
    return head + body + struct.pack("<II", zlib.crc32(data), len(data))


@seed("cpio.valid__newc-crc-hardlinks-symlink-device")
def _():
    return (newc(b"dir", mode=0o40755, ino=2, nlink=2)
            + newc(b"dir/a", mode=0o100644, ino=3, nlink=2)
            + newc(b"dir/b", b"shared hardlink body", ino=3, nlink=2)
            + newc(b"sym", b"dir/a", mode=0o120777, ino=4)
            + newc(b"null", mode=0o20666, ino=5, rdev=(1, 3))
            + newc(b"crc-file", b"checked data", ino=6, crc=True)
            + newc(b"TRAILER!!!", mode=0, ino=0))


@seed("cpio.valid__rpm-wrapped-gzip-odc")
def _():
    lead = (b"\xed\xab\xee\xdb\x03\x00" + struct.pack(">HH", 0, 1)
            + b"pkg-1.0-1".ljust(66, b"\0") + struct.pack(">HH", 1, 5) + b"\0" * 16)

    def section(tag, value):
        return (b"\x8e\xad\xe8\x01\0\0\0\0" + struct.pack(">II", 1, len(value))
                + struct.pack(">IIII", tag, 6, 0, 1) + value)
    payload = (odc(b"./usr", mode=0o40755, ino=1, nlink=2)
               + odc(b"./usr/file", b"rpm payload\n", ino=2)
               + odc(b"./usr/link", b"file", mode=0o120777, ino=3)
               + odc(b"TRAILER!!!", mode=0, ino=0))
    return (lead + pad(section(1000, b"sig\0"), 8) + section(1000, b"pkg\0")
            + gzip_member(payload, fancy=True))


@seed("cpio.boundary__oldbin-le-odd-even-sizes")
def _():
    return (oldbin(b"", b"", ino=1) + oldbin(b"a", b"", ino=2, mtime=0)
            + oldbin(b"ab", b"1", ino=65535, mtime=0xFFFFFFFF)
            + oldbin(b"abc", b"22", ino=0, nlink=65535, mtime=0x7FFFFFFF)
            + oldbin(b"abcd", b"333", ino=3, mtime=0x80000000)
            + oldbin(b"TRAILER!!!", mode=0, ino=0))


@seed("cpio.semantic__crc-mismatch-hardlink-conflict")
def _():
    return (newc(b"one", b"first body", ino=9, nlink=2, crc=True)
            + newc(b"two", b"other, longer body", ino=9, nlink=2, crc=True)
            + newc(b"three", b"third link", ino=9, nlink=2, crc=True)
            + newc(b"dir", b"directory data", mode=0o40755, ino=10, crc=True)
            + newc(b"bad", b"wrong sum", ino=11, crc=True, check=0xDEADBEEF)
            + newc(b"TRAILER!!!", mode=0, ino=0, crc=True))


@seed("cpio.malformed__odc-junk-resync-nonoctal")
def _():
    bad = bytearray(odc(b"bad", b"data", ino=3))
    bad[18:24] = b"99zz88"
    return (odc(b"good", b"data", ino=1) + b"0707junk070" + b"\0" * 21
            + odc(b"resync", b"found", ino=2) + bytes(bad)
            + odc(b"TRAILER!!!", mode=0, ino=0))


@seed("cpio.truncated__oldbin-be-inside-name")
def _():
    second = oldbin(b"a-longer-file-name", b"never reached", ino=2, order=">")
    return oldbin(b"whole", b"big endian", order=">") + second[:26 + 7]


@seed("cpio.oversized__afio-large-filesize")
def _():
    return (afio(b"small", b"afio data")
            + afio(b"huge", b"only this", size=0x7FFFFFFFFFFFFFFF, ino=2**40))


# ----------------------------------------------------------------------- ar
def ar_member(name, data=b"", size=None, mode=b"100644", end=b"`\n", date=b"1704164646"):
    n = b"%d" % (len(data) if size is None else size)
    head = (name.ljust(16) + date.ljust(12) + b"1000".ljust(6) + b"1000".ljust(6)
            + mode.ljust(8) + n.ljust(10) + end)
    return head + pad(data, 2, b"\n")


AR = b"!<arch>\n"


@seed("ar.valid__gnu-symtab-string-table")
def _():
    table = b"a_very_long_member_name.o/\nanother_long_member_name.o/\n"
    names = b"main\0helper\0"
    symlen = 4 + 8 + len(names)
    first = 8 + 60 + symlen + symlen % 2 + 60 + len(table) + len(table) % 2
    body1 = b"object one"
    second = first + 60 + len(body1)
    sym = struct.pack(">III", 2, first, second) + names
    return (AR + ar_member(b"/", sym, mode=b"0") + ar_member(b"//", table)
            + ar_member(b"/0", body1) + ar_member(b"/27", b"object two!")
            + ar_member(b"short.o/", b"odd"))


@seed("ar.boundary__bsd-name-fills-member")
def _():
    return (AR + ar_member(b"__.SYMDEF", struct.pack("<II", 0, 0))
            + ar_member(b"#1/16", b"exactly16bytes.o")
            + ar_member(b"#1/1", b"xD") + ar_member(b"#1/20", b"padded-name.o".ljust(20, b"\0") + b"1")
            + ar_member(b"sixteen-chars-ab", b"") + ar_member(b"one", b"1", date=b"999999999999")
            + ar_member(b"#1/0", b""))


@seed("ar.semantic__bsd-name-longer-than-member")
def _():
    return (AR + ar_member(b"ok.o", b"fine") + ar_member(b"#1/40", b"short name", size=10)
            + ar_member(b"after.o", b"more data that follows the bad member"))


@seed("ar.malformed__gnu-table-unterminated-bad-trailer")
def _():
    return (AR + ar_member(b"//", b"no_terminator_name.o\n/\n\nx/")
            + ar_member(b"plain/", b"data", mode=b"10z9") + ar_member(b"/0", b"data")
            + ar_member(b"bad.o/", b"data", end=b"'\r"))


@seed("ar.truncated__inside-gnu-string-table")
def _():
    table = b"a_very_long_member_name.o/\nanother_long_member_name.o/\n"
    return AR + ar_member(b"first.o/", b"data") + ar_member(b"//", table)[:60 + 31]


@seed("ar.oversized__string-table-16-megabytes")
def _():
    return (AR + ar_member(b"first.o/", b"data")
            + ar_member(b"//", b"name_one.o/\n", size=16000000)
            + ar_member(b"/0", b"data", size=9999999999))


# -------------------------------------------------------------------- mtree
@seed("mtree.valid__signature-set-nested-digests")
def _():
    d = b"hello\n"
    lines = [
        "#mtree", "# comment line", "",
        "/set type=file uid=1000 gid=1000 uname=user gname=group mode=0644 nlink=1",
        ".               type=dir mode=0755 nlink=3",
        "    file\\040one  size=6 time=1704164646.123456789 cksum=3015617425 \\",
        "        md5digest=" + hashlib.md5(d).hexdigest() + " \\",
        "        sha1digest=" + hashlib.sha1(d).hexdigest() + " \\",
        "        sha256digest=" + hashlib.sha256(d).hexdigest(),
        "    digests      size=6 rmd160digest=" + "ab" * 20 + " \\",
        "        sha384=" + hashlib.sha384(d).hexdigest() + " \\",
        "        sha512=" + hashlib.sha512(d).hexdigest(),
        "    sub          type=dir mode=u=rwx,go=rx flags=uchg,nodump",
        "/unset uname mode",
        "        link     type=link link=../file\\040one mode=0777",
        "        pipe     type=fifo optional",
        "    ..",
        "..", "",
    ]
    return "\n".join(lines).encode()


@seed("mtree.valid__unsigned-path-last-devices")
def _():
    return (b"type=dir mode=0755 uid=0 gid=0 ./dev\n"
            b"type=char mode=0666 device=native,1,3 uid=0 gid=0 ./dev/null\n"
            b"type=block mode=0660 device=linux,8,1 inode=77 ./dev/sda1\n"
            b"type=char mode=0600 device=freebsd,12,34 resdevice=netbsd,1,2 ./dev/cua\n"
            b"type=char mode=0600 device=0x1234 ./dev/raw\n"
            b"type=socket mode=0600 time=1704164646.0 ./dev/log\n"
            b"type=file mode=0644 size=12 nochange ./etc/conf\n")


@seed("mtree.boundary__digest-length-and-integer-limits")
def _():
    return (b"#mtree\n"
            b"./d31 type=file md5=" + b"a" * 31 + b"\n"
            b"./d32 type=file md5=" + b"a" * 32 + b"\n"
            b"./d33 type=file md5=" + b"a" * 33 + b"\n"
            b"./d0 type=file sha256=\n"
            b"./t1 type=file time=9223372036854775807.999999999 size=0\n"
            b"./t2 type=file time=-9223372036854775808.0 size=1\n"
            b"./t3 type=file time=9223372036854775808.1000000000 mode=07777\n"
            b"./s1 type=file size=9223372036854775806 uid=4294967295 gid=4294967296\n"
            b"./s2 type=file size=9223372036854775808 mode=010000 nlink=0\n")


@seed("mtree.semantic__duplicate-conflicts-dotdot-root")
def _():
    return (b"#mtree\n/set type=dir mode=0755\n..\n..\n"
            b"./same type=file size=10 mode=0644\n"
            b"./same type=dir size=20 link=elsewhere\n"
            b"./same type=link\n"
            b"file type=file link=not-a-link device=native,1,2 contents=./missing\n"
            b"    child type=file\n"
            b"./file/under/file type=file optional nochange\n"
            b"/unset all\n./same size=30\n")


@seed("mtree.malformed__bad-escapes-devices-keywords")
def _():
    return (b"#mtree\n"
            b"./esc\\9\\x\\04\\\\\\s\\t\\#\\M-a\\^A type=file\n"
            b"./dev1 type=char device=nosuch,1,2\n"
            b"./dev2 type=char device=native,1,2,3,4,5\n"
            b"./dev3 type=char device=bsdos,,\n"
            b"./hex type=file md5=zz" + b"0" * 30 + b"\n"
            b"./kw type=unknown =novalue nokey= mode=abc time=x.y size=-\n"
            b"/set\n/unset\n/bogus type=file\n./after type=file\n")


@seed("mtree.truncated__after-line-continuation")
def _():
    return (b"#mtree\n/set type=file uid=0 mode=0644\n./whole size=3\n"
            b"./cut size=4096 time=1704164646.5 \\\n    sha256digest=0123456789abcd\\")


@seed("mtree.oversized__huge-size-nlink-device")
def _():
    return (b"#mtree\n/set type=file nlink=4294967295\n"
            b"./big size=9223372036854775807 inode=18446744073709551615\n"
            b"./hex size=0x7fffffffffffffff uid=0x7fffffffffffffff\n"
            b"./oct size=0777777777777777777777 mode=0777777777777\n"
            b"./digits size=" + b"9" * 400 + b"\n"
            b"./dev type=block device=native,4294967295,18446744073709551615\n"
            b"./" + b"deep/" * 300 + b"leaf size=99999999999\n")


# --------------------------------------------------------------------- warc
def warc(kind, body, uri=None, version=b"1.0", length=None, date=b"2024-01-02T03:04:06Z",
         extra=(), number=1, tail=b"\r\n\r\n"):
    h = [b"WARC/" + version, b"WARC-Type: " + kind]
    if uri is not None:
        h.append(b"WARC-Target-URI: " + uri)
    if date is not None:
        h.append(b"WARC-Date: " + date)
    h.append(b"WARC-Record-ID: <urn:uuid:00000000-0000-4000-8000-%012d>" % number)
    h.extend(extra)
    if length is not False:
        h.append(b"Content-Length: " + (b"%d" % len(body) if length is None else length))
    return b"\r\n".join(h) + b"\r\n\r\n" + body + tail


HTTP = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\n\r\n"
        b"<html></html>")


@seed("warc.valid__v10-info-response-resource")
def _():
    return (warc(b"warcinfo", b"software: seedgen/1.0\r\nformat: WARC File Format 1.0\r\n",
                 extra=[b"Content-Type: application/warc-fields"])
            + warc(b"request", b"GET /a/index.html HTTP/1.1\r\nHost: example.com\r\n\r\n",
                   b"http://example.com/a/index.html", number=2)
            + warc(b"response", HTTP, b"http://example.com/a/index.html", number=3,
                   extra=[b"Content-Type: application/http; msgtype=response"])
            + warc(b"resource", b"file contents", b"file:///var/www/data.txt", number=4,
                   extra=[b"Last-Modified: 2023-05-06T07:08:09Z"]))


@seed("warc.valid__v018-gzip-member-per-record")
def _():
    records = [
        warc(b"warcinfo", b"software: old\r\n", version=b"0.18"),
        warc(b"metadata", b"via: none\r\n", b"http://example.com/m", b"0.18", number=2),
        warc(b"resource", b"ftp body", b"ftp://example.com/pub/f.bin", b"0.18", number=3),
        warc(b"revisit", b"", b"http://example.com/r", b"0.18", number=4),
        warc(b"conversion", b"converted", b"urn://conv/x", b"0.18", number=5),
        warc(b"response", HTTP, b"https://example.com/dir/", b"0.18", number=6),
        warc(b"response", HTTP, b"https://example.com/q?a=b&c=d", b"0.18", number=7),
    ]
    return b"".join(gzip_member(r) for r in records)


@seed("warc.boundary__content-length-zero-one-int64max")
def _():
    return (warc(b"resource", b"", b"file:///zero", version=b"0.12", date=b"1970-01-01T00:00:00Z")
            + warc(b"resource", b"1", b"file:///one", number=2, date=b"9999-12-31T23:59:59Z")
            + warc(b"resource", b"x", b"http://h/", number=3)
            + warc(b"resource", b"x", b"http://h/a", number=4, date=b"2024-02-29T23:59:60Z")
            + warc(b"resource", b"tail", b"file:///max", number=5,
                   length=b"9223372036854775807"))


@seed("warc.semantic__length-mismatch-duplicate-fields")
def _():
    return (warc(b"resource", b"good", b"file:///good")
            + warc(b"warcinfo", b"in: fo\r\n", b"file:///info-with-uri", number=2)
            + warc(b"resource", b"dates", b"file:///dates", number=3,
                   date=b"2024-02-31T25:61:61Z",
                   extra=[b"WARC-Type: request", b"WARC-Target-URI: file:///second",
                          b"Last-Modified: 1960-01-01T00:00:00Z", b"Content-Length: 5"])
            + warc(b"resource", b"this body is longer than announced", b"file:///short",
                   number=4, length=b"9")
            + warc(b"resource", b"after", b"file:///after", number=5))


@seed("warc.malformed__bad-uri-missing-length-version")
def _():
    return (warc(b"resource", b"a", b"no-scheme-here")
            + warc(b"resource", b"b", b"x://", number=2)
            + warc(b"resource", b"c", b"http://host-only", number=3)
            + warc(b"nonsense", b"d", b"file:///sp ace\tname", number=4)
            + warc(b"resource", b"e", b"file:///bad-date", number=5, date=b"yesterday")
            + warc(b"resource", b"f", b"file:///no-length", number=6, length=False)
            + warc(b"resource", b"g", b"file:///bad-version", b"9.x", number=7))


@seed("warc.truncated__inside-second-header")
def _():
    second = warc(b"response", HTTP, b"http://example.com/cut", number=2)
    return (warc(b"resource", b"complete", b"file:///complete")
            + second[:second.index(b"Content-Length") + 11])


@seed("warc.oversized__four-gigabyte-skipped-and-read")
def _():
    return (warc(b"resource", b"ok", b"file:///ok")
            + warc(b"response", HTTP, b"http://example.com/" + b"p" * 2000, number=2,
                   length=b"4294967296"))


# ---------------------------------------------------------------------- lha
def crc16(data):
    crc = 0
    for b in data:
        crc ^= b
        for _i in range(8):
            crc = (crc >> 1) ^ (0xA001 if crc & 1 else 0)
    return crc


def lzh_write_lens(bits, lens, nbits, special):
    n = max((i + 1 for i, l in enumerate(lens) if l), default=0)
    bits.put(n, nbits)
    i = 0
    while i < n:
        l = lens[i]
        i += 1
        if l <= 6:
            bits.put(l, 3)
        else:
            bits.put(7, 3)
            for _i in range(l - 7):
                bits.put(1, 1)
            bits.put(0, 1)
        if special and i == 3:
            while i < 6 and lens[i] == 0:
                i += 1
            bits.put(i - 3, 2)


def lzh_table(symbols, size):
    """Returns (lengths or None, codes); None means a single zero-bit code."""
    freq = count(symbols)
    if len(freq) < 2:
        return None, {s: (0, 0) for s in freq}
    lens = huff_lengths(freq, size)
    return lens, canonical(lens)


def lzh_encode(data, method):
    """One-block static Huffman encoder for -lh5-, -lh6- and -lh7-."""
    window, np, pbits = {5: (13, 14, 4), 6: (15, 16, 5), 7: (16, 17, 5)}[method]
    ops = []
    for t in lz77(data, 0, 256, (1 << window) - 1):
        if isinstance(t, int):
            ops.append((t, None, 0))
        else:
            ops.append((t[1] - 3 + 256, (t[0] - 1).bit_length(), t[0] - 1))
    bits = Bits()
    bits.put(len(ops), 16)
    clens, ccodes = lzh_table([o[0] for o in ops], 510)
    if clens is None:
        bits.put(0, 5)
        bits.put(0, 5)
        bits.put(0, 9)
        bits.put(ops[0][0], 9)
    else:
        n = max(i + 1 for i, l in enumerate(clens) if l)
        seq = []
        i = 0
        while i < n:
            if clens[i]:
                seq.append((clens[i] + 2, 0, 0))
                i += 1
                continue
            z = 0
            while i + z < n and clens[i + z] == 0:
                z += 1
            i += z
            if z < 3:
                seq += [(0, 0, 0)] * z
            elif z <= 18:
                seq.append((1, z - 3, 4))
            elif z == 19:
                seq += [(0, 0, 0), (1, 15, 4)]
            else:
                seq.append((2, z - 20, 9))
        tlens, tcodes = lzh_table([s[0] for s in seq], 19)
        if tlens is None:
            bits.put(0, 5)
            bits.put(seq[0][0], 5)
        else:
            lzh_write_lens(bits, tlens, 5, True)
        bits.put(n, 9)
        for sym, val, nb in seq:
            bits.put(*tcodes[sym])
            bits.put(val, nb)
    used = [o[1] for o in ops if o[1] is not None]
    plens, pcodes = lzh_table(used, np)
    if plens is None:
        bits.put(0, pbits)
        bits.put(used[0] if used else 0, pbits)
    else:
        lzh_write_lens(bits, plens, pbits, False)
    for c, p, d in ops:
        bits.put(*ccodes[c])
        if p is not None:
            bits.put(*pcodes[p])
            if p > 1:
                bits.put(d - (1 << (p - 1)), p - 1)
    return bits.to_bytes()


def lha_fixed(method, comp_size, orig_size, stamp, level):
    return method + struct.pack("<III", comp_size, orig_size, stamp) + bytes([0x20, level])


def lha0(name, method, comp, data, unix=True):
    body = (lha_fixed(method, len(comp), len(data), DOS_DATE << 16 | DOS_TIME, 0)
            + bytes([len(name)]) + name + struct.pack("<H", crc16(data)))
    if unix:
        body += b"U\0" + struct.pack("<IHHH", MTIME, 0o100644, 1000, 1000)
    return bytes([len(body), sum(body) & 255]) + body + comp


def ext_chain(exts, width):
    fmt = "<H" if width == 2 else "<I"
    blobs = [bytes([t]) + d for t, d in exts]
    sizes = [len(b) + width for b in blobs] + [0]
    out = b"".join(b + struct.pack(fmt, sizes[i + 1]) for i, b in enumerate(blobs))
    return struct.pack(fmt, sizes[0]), out


def lha1(name, method, comp, data, exts=(), first=None):
    size, chain = ext_chain(exts, 2)
    body = (lha_fixed(method, len(comp) + len(chain), len(data),
                      DOS_DATE << 16 | DOS_TIME, 1)
            + bytes([len(name)]) + name + struct.pack("<H", crc16(data)) + b"U"
            + (size if first is None else first))
    return bytes([len(body), sum(body) & 255]) + body + chain + comp


def lha23(level, method, comp, data, exts, header_crc=None, data_crc=None,
          comp_size=None, orig_size=None, header_size=None):
    width = 2 if level == 2 else 4
    size, chain = ext_chain([(0, b"\0\0")] + list(exts), width)
    fixed = lha_fixed(method, len(comp) if comp_size is None else comp_size,
                      len(data) if orig_size is None else orig_size, MTIME, level)
    fixed += struct.pack("<H", crc16(data) if data_crc is None else data_crc) + b"U"
    total = 2 + len(fixed) + (4 if level == 3 else 0) + width + len(chain)
    if level == 2:
        tail = b""
        if total & 255 == 0:
            tail = b"\0"
            total += 1
        h = bytearray(struct.pack("<H", total) + fixed + size + chain + tail)
        pos = 27
    else:
        announced = total if header_size is None else header_size
        h = bytearray(struct.pack("<H", 4) + fixed + struct.pack("<I", announced)
                      + size + chain)
        pos = 33
    crc = crc16(h) if header_crc is None else header_crc
    h[pos:pos + 2] = struct.pack("<H", crc)
    return bytes(h) + comp


def filetime(t):
    return (t + 11644473600) * 10000000


UNIX_EXTS = [(0x50, struct.pack("<H", 0o100640)), (0x51, struct.pack("<HH", 1000, 1000)),
             (0x52, b"group"), (0x53, b"user"), (0x54, struct.pack("<I", MTIME))]


@seed("lha.valid__level0-stored-level1-lh5-directory")
def _():
    return (lha0(b"stored.txt", b"-lh0-", b"stored data", b"stored data")
            + lha0(b"sub\\dos.txt", b"-lz4-", b"lz4 stored", b"lz4 stored", unix=False)
            + lha1(b"", b"-lhd-", b"", b"",
                   [(2, b"dir\xffsub\xff"), (0x50, struct.pack("<H", 0o40755))])
            + lha1(b"text.txt", b"-lh5-", lzh_encode(TEXT, 5), TEXT,
                   [(2, b"dir\xffsub\xff")] + UNIX_EXTS) + b"\0")


@seed("lha.valid__level2-lh6-symlink-level3-lh7")
def _():
    times = struct.pack("<QQQ", filetime(MTIME - 9), filetime(MTIME), filetime(MTIME + 9))
    lh7 = lzh_encode(TEXT[::-1], 7)
    return (lha23(2, b"-lh6-", lzh_encode(TEXT, 6), TEXT,
                  [(1, b"level2.txt"), (2, b"top\xffnext\xff"), (0x40, b"\x21\0"),
                   (0x41, times)] + UNIX_EXTS)
            + lha23(2, b"-lhd-", b"", b"",
                    [(1, b"link|level2.txt"), (0x50, struct.pack("<H", 0o120777))])
            + lha23(3, b"-lh7-", lh7, TEXT[::-1],
                    [(1, "caf\u00e9.txt".encode()), (0x46, struct.pack("<I", 65001)),
                     (0x42, struct.pack("<QQ", len(lh7), len(TEXT)))] + UNIX_EXTS)
            + b"\0")


@seed("lha.boundary__max-name-empty-onebyte-padded-header")
def _():
    run = b"A" * 257
    return (lha0(b"n" * 221, b"-lh0-", b"", b"")
            + lha1(b"one", b"-lh5-", lzh_encode(b"Q", 5), b"Q")
            + lha1(b"run", b"-lh5-", lzh_encode(run, 5), run)
            + lha23(2, b"-lh0-", b"z", b"z", [(1, b"p" * 222)])
            + lha23(2, b"-lh0-", b"", b"", [(1, b"q" * 221), (2, b"")]) + b"\0")


@seed("lha.semantic__wrong-crcs-conflicting-sizes")
def _():
    comp = lzh_encode(TEXT, 5)
    return (lha23(2, b"-lh5-", comp, TEXT, [(1, b"bad-data-crc")], data_crc=0x1234)
            + lha23(2, b"-lh5-", comp, TEXT, [(1, b"longer")], orig_size=len(TEXT) + 500)
            + lha23(2, b"-lh0-", b"12345", b"12345",
                    [(1, b"first"), (1, b"second"),
                     (0x42, struct.pack("<QQ", 5, 3))])
            + lha23(2, b"-lh0-", b"abc", b"abc", [(1, b"bad-header-crc")],
                    header_crc=0xBEEF) + b"\0")


@seed("lha.malformed__bad-huffman-method-ext-size")
def _():
    broken = Bits()
    broken.put(40, 16)
    broken.put(5, 5)
    for l in (1, 1, 1):
        broken.put(l, 3)
    broken.put(0, 2)
    broken.put(0x249249, 40)
    raw = broken.to_bytes()
    return (lha1(b"unknown", b"-lh9-", b"????", b"????")
            + lha1(b"badtable", b"-lh5-", raw, b"x" * 40)
            + lha1(b"badext", b"-lh0-", b"data", b"data", [(1, b"name")], first=b"\x02\0")
            + b"\0")


@seed("lha.truncated__inside-lh7-bitstream")
def _():
    comp = lzh_encode(TEXT, 7)
    whole = lha23(2, b"-lh7-", comp, TEXT, [(1, b"cut.txt")] + UNIX_EXTS)
    return lha0(b"whole", b"-lh0-", b"ok", b"ok") + whole[:-(len(comp) // 2)]


@seed("lha.oversized__level3-64bit-sizes-header-length")
def _():
    big = struct.pack("<QQ", 2**62, 2**63 - 1)
    return (lha23(3, b"-lh0-", b"tiny", b"tiny", [(1, b"ok")])
            + lha23(3, b"-lh5-", lzh_encode(TEXT, 5), TEXT, [(1, b"huge"), (0x42, big)],
                    comp_size=0xFFFFFFFF, orig_size=0xFFFFFFFF)
            + lha23(3, b"-lh0-", b"x", b"x", [(1, b"header")], header_size=0x7FFFFFFF))


# ---------------------------------------------------------------------- cab
LZX_SLOTS = {15: 30, 16: 32, 17: 34, 18: 36, 19: 38, 20: 42, 21: 50}


def lzx_extra(slot):
    return 0 if slot < 4 else min(17, slot // 2 - 1)


def lzx_tree(bits, lens):
    """Write code lengths with a pre-tree; all previous lengths are zero."""
    seq = []
    i = 0
    while i < len(lens):
        z = 0
        while i + z < len(lens) and lens[i + z] == 0:
            z += 1
        if z >= 20:
            z = min(z, 51)
            seq.append((18, z - 20, 5))
            i += z
        elif z >= 4:
            z = min(z, 19)
            seq.append((17, z - 4, 4))
            i += z
        else:
            seq.append(((17 - lens[i]) % 17, 0, 0))
            i += 1
    freq = count(s[0] for s in seq)
    for s in (0, 1):
        if len(freq) < 2:
            freq.setdefault(s, 1)
    pre = huff_lengths(freq, 20)
    codes = canonical(pre)
    for l in pre:
        bits.put(l, 4)
    for sym, val, nb in seq:
        bits.put(*codes[sym])
        bits.put(val, nb)


def lzx_encode(data, window, aligned=False, raw_prefix=0, e8_size=None):
    """One LZX frame: optional uncompressed block, then a verbatim/aligned block."""
    slots = LZX_SLOTS[window]
    base = [0]
    for s in range(slots):
        base.append(base[-1] + (1 << lzx_extra(s)))
    bits = Bits()
    if e8_size is None:
        bits.put(0, 1)
    else:
        bits.put(1, 1)
        bits.put(e8_size >> 16, 16)
        bits.put(e8_size & 0xFFFF, 16)
    if raw_prefix:  # must be even
        bits.put(3, 3)
        bits.put(raw_prefix, 24)
        bits.align(16)
        raw = struct.pack("<III", 1, 1, 1) + data[:raw_prefix]
        for i in range(0, len(raw), 2):
            bits.put(raw[i + 1], 8)
            bits.put(raw[i], 8)
    ops = []
    recent = [1, 1, 1]
    for t in lz77(data, raw_prefix, 257, (1 << window) - 3):
        if isinstance(t, int):
            ops.append((t, None, 0, 0))
            continue
        dist, length = t
        if dist in recent:
            slot = recent.index(dist)
            recent[0], recent[slot] = recent[slot], recent[0]
            value = 0
        else:
            recent = [dist, recent[0], recent[1]]
            slot = max(s for s in range(slots) if base[s] <= dist + 2)
            value = dist + 2 - base[slot]
        head = min(length - 2, 7)
        ops.append((256 + slot * 8 + head, length - 9 if head == 7 else None,
                    value, lzx_extra(slot)))
    bits.put(2 if aligned else 1, 3)
    bits.put(len(data) - raw_prefix, 24)
    if aligned:
        for _i in range(8):
            bits.put(3, 3)
    freq = count(o[0] for o in ops)
    for s in (0, 1):
        if len(freq) < 2:
            freq.setdefault(s, 1)
    mlens = huff_lengths(freq, 256 + 8 * slots)
    mcodes = canonical(mlens)
    lfreq = count(o[1] for o in ops if o[1] is not None)
    if len(lfreq) == 1:
        lfreq[0 if 0 not in lfreq else 1] = 1
    llens = huff_lengths(lfreq, 249)
    lcodes = canonical(llens)
    lzx_tree(bits, mlens[:256])
    lzx_tree(bits, mlens[256:])
    lzx_tree(bits, llens)
    for main, footer, value, nb in ops:
        bits.put(*mcodes[main])
        if footer is not None:
            bits.put(*lcodes[footer])
        if aligned and nb >= 3:
            bits.put(value >> 3, nb - 3)
            bits.put(value & 7, 3)
        else:
            bits.put(value, nb)
    return [(bits.to_words(), len(data))]


def mszip(data):
    blocks = []
    for i in range(0, len(data), 32768):
        chunk = data[i:i + 32768]
        if i:
            c = zlib.compressobj(9, zlib.DEFLATED, -15, 8, zlib.Z_DEFAULT_STRATEGY,
                                 data[i - 32768:i])
        else:
            c = zlib.compressobj(9, zlib.DEFLATED, -15)
        blocks.append((b"CK" + c.compress(chunk) + c.flush(), len(chunk)))
    return blocks


def cab_sum(data, value=0):
    whole = len(data) // 4 * 4
    for (word,) in struct.iter_unpack("<I", data[:whole]):
        value ^= word
    return value ^ int.from_bytes(data[whole:], "big")


def cab_file(name, size, offset, folder=0, attr=0x20):
    return (struct.pack("<IIHHHH", size, offset, folder, DOS_DATE, DOS_TIME, attr)
            + name + b"\0")


def cab(folders, files, reserve=None, prev=None, following=None, size=None,
        sum_xor=0):
    """folders: (compression type, [(payload, uncompressed size)], block count or None)."""
    flags = 0
    opt = b""
    fres = dres = b""
    if reserve:
        hres, fres, dres = reserve
        flags |= 4
        opt += struct.pack("<HBB", len(hres), len(fres), len(dres)) + hres
    if prev:
        flags |= 1
        opt += prev[0] + b"\0" + prev[1] + b"\0"
    if following:
        flags |= 2
        opt += following[0] + b"\0" + following[1] + b"\0"
    files_off = 36 + len(opt) + len(folders) * (8 + len(fres))
    file_table = b"".join(files)
    pos = files_off + len(file_table)
    folder_table = b""
    body = b""
    for ctype, blocks, announced in folders:
        n = len(blocks) if announced is None else announced
        folder_table += struct.pack("<IHH", pos + len(body), n, ctype) + fres
        for payload, usize in blocks:
            rest = struct.pack("<HH", len(payload), usize) + dres
            csum = cab_sum(rest, cab_sum(payload)) ^ sum_xor
            body += struct.pack("<I", csum) + rest + payload
    total = pos + len(body)
    head = b"MSCF" + struct.pack("<IIIIIBBHHHHH", 0, total if size is None else size,
                                 0, files_off, 0, 3, 1, len(folders), len(files),
                                 flags, 0x1234, 0)
    return head + opt + folder_table + file_table + body


@seed("cab.valid__sfx-stored-reserve-two-folders")
def _():
    stub = (b"MZ" + b"\0" * 58 + struct.pack("<I", 64) + b"PE\0\0").ljust(256, b"\0")
    return stub + cab(
        [(0, [(b"stored file oneTWO", 18)], None), (0, [(b"second folder", 13)], None)],
        [cab_file(b"one.txt", 15, 0), cab_file(b"dir\\two.txt", 3, 15, 0, 0x21),
         cab_file("caf\u00e9.txt".encode(), 13, 0, 1, 0xA0)],
        reserve=(b"HEADRESERVE!", b"FOLD", b"DATARES"))


@seed("cab.valid__mszip-two-blocks-shared-window")
def _():
    data = (TEXT * 60)[:40000]
    return cab([(1, mszip(data), None)],
               [cab_file(b"a.txt", 100, 0), cab_file(b"spans.txt", 39000, 100),
                cab_file(b"last.txt", 900, 39100)])


@seed("cab.valid__lzx-verbatim-window16")
def _():
    data = TEXT + b"\0" * 400 + TEXT[:200]
    return cab([(0x1003, lzx_encode(data, 16), None)],
               [cab_file(b"text.txt", len(TEXT), 0),
                cab_file(b"rest.bin", len(data) - len(TEXT), len(TEXT))])


@seed("cab.valid__lzx-uncompressed-aligned-e8-translation")
def _():
    code = b"".join(b"\x55\x8b\xec\xe8" + struct.pack("<I", 64 + i * 8) + b"\x90\xc3"
                    for i in range(40))
    data = code + TEXT + code[:100]
    return cab([(0x1103, lzx_encode(data, 17, aligned=True, raw_prefix=60,
                                    e8_size=len(data)), None)],
               [cab_file(b"code.exe", len(data), 0, 0, 0x60)])


@seed("cab.boundary__mszip-32768-plus-one-empty-file")
def _():
    data = b"\0" + b"ab" * 16383 + b"c" + b"d"
    return cab([(1, mszip(data), None)],
               [cab_file(b"empty", 0, 0), cab_file(b"one", 1, 0),
                cab_file(b"b32767", 32767, 1), cab_file(b"tail", 1, 32768),
                cab_file(b"n" * 255, 0, 32769)])


@seed("cab.boundary__lzx-window-15-21-22")
def _():
    n = len(TEXT)
    return cab([(0x0F03, lzx_encode(TEXT, 15), None),
                (0x1503, lzx_encode(TEXT, 21, aligned=True), None),
                (0x1603, lzx_encode(TEXT, 21), None)],
               [cab_file(b"w15", n, 0, 0), cab_file(b"w21", n, 0, 1),
                cab_file(b"w22", n, 0, 2)])


@seed("cab.semantic__continued-folders-overlap-badsum")
def _():
    return cab([(1, mszip(TEXT), None), (0, [(b"stored bytes", 12)], None)],
               [cab_file(b"from-prev", 50, 0, 0xFFFD), cab_file(b"a", 100, 20, 0),
                cab_file(b"overlap", 100, 60, 0), cab_file(b"beyond", 64, 5000, 0),
                cab_file(b"to-next", 40, 0, 0xFFFE)],
               prev=(b"prev.cab", b"disk 1"), following=(b"next.cab", b"disk 3"),
               size=99, sum_xor=0x01010101)


@seed("cab.malformed__mszip-missing-ck-and-quantum")
def _():
    payload, n = mszip(TEXT)[0]
    return cab([(1, mszip(TEXT), None), (0x0722, [(b"quantum?", 64)], None),
                (1, [(b"KC" + payload[2:], n)], None)],
               [cab_file(b"good", n, 0, 0), cab_file(b"quantum", 64, 0, 1),
                cab_file(b"bad-signature", n, 0, 2)])


@seed("cab.truncated__inside-lzx-block")
def _():
    blocks = lzx_encode(TEXT, 18)
    whole = cab([(0, [(b"intact", 6)], None), (0x1203, blocks, None)],
                [cab_file(b"intact", 6, 0, 0), cab_file(b"cut", len(TEXT), 0, 1)])
    return whole[:-(len(blocks[0][0]) // 3)]


@seed("cab.oversized__block-count-65535-file-2gb")
def _():
    data = b"\0" * 32768
    return cab([(1, mszip(data), 65535)],
               [cab_file(b"small", 10, 0), cab_file(b"huge", 0x7FFF8000 - 10, 10)],
               size=0xFFFFFFFF)


def main():
    if len(sys.argv) != 2:
        print("usage: %s OUTPUT_DIR" % sys.argv[0], file=sys.stderr)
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
        except Exception as exc:
            print("%s: %s: %s" % (name, type(exc).__name__, exc), file=sys.stderr)
    print("wrote %d of %d seeds" % (written, len(SEEDS)))
    return 0 if written else 1


if __name__ == "__main__":
    sys.exit(main())
```