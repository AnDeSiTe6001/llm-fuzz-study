```python
#!/usr/bin/env python3
"""Generate deterministic seed files for fuzzing libarchive's readers."""
import base64
import binascii
import bz2
import gzip
import hashlib
import heapq
import os
import struct
import sys
import zlib

SEEDS = []
T0 = 1600000000
TEXT = b"The quick brown fox jumps over the lazy dog. The lazy dog sleeps.\n"


def seed(name):
    def deco(fn):
        SEEDS.append((name, fn))
        return fn
    return deco


# --------------------------------------------------------------- bit tools

class Bits:
    """MSB-first bit writer."""

    def __init__(self):
        self.parts = []
        self.n = 0

    def put(self, value, count):
        if count:
            self.parts.append(format(value & ((1 << count) - 1), "0%db" % count))
            self.n += count

    def to_bytes(self, align=8):
        s = "".join(self.parts)
        s += "0" * (-len(s) % align)
        return int(s, 2).to_bytes(len(s) // 8, "big") if s else b""


def huff_lengths(freq):
    heap = [(f, i, (i,)) for i, f in enumerate(freq) if f]
    lens = [0] * len(freq)
    if len(heap) == 1:
        lens[heap[0][1]] = 1
        return lens
    heapq.heapify(heap)
    serial = len(freq)
    while len(heap) > 1:
        a = heapq.heappop(heap)
        b = heapq.heappop(heap)
        syms = a[2] + b[2]
        for s in syms:
            lens[s] += 1
        heapq.heappush(heap, (a[0] + b[0], serial, syms))
        serial += 1
    return lens


def canon(lens):
    codes = {}
    code = 0
    for ln in range(1, max(lens, default=0) + 1):
        for s, l in enumerate(lens):
            if l == ln:
                codes[s] = (code, ln)
                code += 1
        code <<= 1
    return codes


def lz_tokens(data, window, maxlen):
    """Greedy LZ77: ints are literals, tuples are (length, distance)."""
    out = []
    last = {}
    i = 0
    while i < len(data):
        key = data[i:i + 3]
        j = last.get(key) if len(key) == 3 else None
        n = 0
        if j is not None and i - j <= window:
            while n < maxlen and i + n < len(data) and data[j + n] == data[i + n]:
                n += 1
        if n >= 3:
            out.append((n, i - j))
        else:
            out.append(data[i])
            n = 1
        for k in range(i, i + n):
            if k + 3 <= len(data):
                last[data[k:k + 3]] = k
        i += n
    return out


# --------------------------------------------------------------------- tar

USTAR = b"ustar\x0000"
GNU = b"ustar  \x00"


def octal(v, width):
    return b"%0*o\0" % (width - 1, v)


def base256(v, width):
    raw = bytearray((v & ((1 << (8 * width)) - 1)).to_bytes(width, "big"))
    raw[0] |= 0x80
    return bytes(raw)


def pad512(b):
    return b + bytes(-len(b) % 512)


def tar_hdr(name, size=0, typ=b"0", mode=0o644, link=b"", magic=USTAR,
            prefix=b"", dev=(0, 0), patch=None, badsum=False):
    h = bytearray(512)

    def put(off, val):
        h[off:off + len(val)] = val

    put(0, name[:100])
    put(100, octal(mode, 8))
    put(108, octal(1000, 8))
    put(116, octal(1000, 8))
    put(124, octal(size, 12))
    put(136, octal(T0, 12))
    put(156, typ)
    put(157, link[:100])
    if magic:
        put(257, magic)
        put(265, b"user")
        put(297, b"user")
        put(329, octal(dev[0], 8))
        put(337, octal(dev[1], 8))
        put(345, prefix[:155])
    for off, val in (patch or {}).items():
        put(off, val)
    h[148:156] = b" " * 8
    total = sum(h) + (77 if badsum else 0)
    h[148:156] = b"%06o\0 " % total
    return bytes(h)


def tar_file(name, body=b"", **kw):
    return tar_hdr(name, len(body), **kw) + pad512(body)


def pax_rec(key, value):
    rest = b" " + key + b"=" + value + b"\n"
    n = len(rest)
    while n != len(rest) + len(str(n)):
        n = len(rest) + len(str(n))
    return str(n).encode() + rest


def pax(records, typ=b"x"):
    body = b"".join(pax_rec(k, v) for k, v in records)
    return tar_file(b"PaxHeaders/entry", body, typ=typ)


TAR_END = bytes(1024)


def gnu_sparse():
    chunks = [(i * 1536, 512) for i in range(6)]
    real = 6 * 1536
    ents = [octal(o, 12) + octal(n, 12) for o, n in chunks]
    ents.append(octal(real, 12) + octal(0, 12))
    hdr = tar_hdr(b"sparse.bin", 6 * 512, typ=b"S", magic=GNU, patch={
        345: octal(T0 + 1, 12), 357: octal(T0 + 2, 12),
        386: b"".join(ents[:4]), 482: b"\x01", 483: octal(real, 12)})
    ext = b"".join(ents[4:]).ljust(512, b"\0")
    data = b"".join(bytes([65 + i]) * 512 for i in range(6))
    return hdr, ext, data


@seed("tar.valid__gnu-longname-old-sparse")
def _():
    name = b"dir/" + b"long-name-" * 14 + b".txt"
    link = b"target/" + b"long-link-" * 13
    hdr, ext, data = gnu_sparse()
    return (tar_file(b"././@LongLink", link + b"\0", typ=b"K", magic=GNU)
            + tar_file(b"././@LongLink", name + b"\0", typ=b"L", magic=GNU)
            + tar_hdr(name, typ=b"2", link=link, magic=GNU)
            + hdr + ext + data
            + tar_file(b"after", b"after sparse\n", magic=GNU) + TAR_END)


@seed("tar.valid__pax-sparse-1-0-xattr-acl")
def _():
    smap = pad512(b"3\n0\n512\n2048\n100\n4096\n0\n")
    body = smap + b"x" * 512 + b"y" * 100
    recs = [
        (b"GNU.sparse.major", b"1"), (b"GNU.sparse.minor", b"0"),
        (b"GNU.sparse.name", b"real/sparse-name"),
        (b"GNU.sparse.realsize", b"4096"),
        (b"mtime", b"1600000000.123456789"), (b"atime", b"1600000001.5"),
        (b"ctime", b"1600000002.25"),
        (b"LIBARCHIVE.creationtime", b"1500000000.75"),
        (b"SCHILY.xattr.user.note", b"binary\0value"),
        (b"LIBARCHIVE.xattr.user.b64%20key", base64.b64encode(b"hello xattr").rstrip(b"=")),
        (b"SCHILY.acl.access",
         b"user::rw-,user:user:r--:1000,group::r--,mask::r--,other::r--"),
        (b"SCHILY.fflags", b"nodump"),
        (b"SCHILY.dev", b"2049"), (b"SCHILY.ino", b"12345"), (b"SCHILY.nlink", b"1"),
    ]
    acl_dir = [
        (b"SCHILY.acl.default", b"user::rwx,group::r-x,other::r-x"),
        (b"path", b"d\xc3\xa9p\xc3\xb4t/"), (b"uname", b"user"), (b"gname", b"user"),
        (b"uid", b"3000000"), (b"gid", b"3000001"),
    ]
    return (pax(recs) + tar_file(b"GNUSparseFile.0/sparse", body)
            + pax(acl_dir) + tar_hdr(b"depot/", typ=b"5", mode=0o755) + TAR_END)


@seed("tar.valid__pax-global-mac-metadata-sparse-0-1")
def _():
    finder = b"TEXTttxt" + bytes(24)
    apple = (struct.pack(">II16sH", 0x00051607, 0x00020000, b"Mac OS X        ", 2)
             + struct.pack(">III", 9, 50, 32) + struct.pack(">III", 2, 82, 4)
             + finder + b"rsrc")
    sparse = [(b"GNU.sparse.size", b"3000"), (b"GNU.sparse.numblocks", b"2"),
              (b"GNU.sparse.name", b"sparse01"), (b"GNU.sparse.map", b"0,10,2000,20")]
    return (pax([(b"comment", b"global"), (b"gname", b"user")], typ=b"g")
            + tar_file(b"folder/._doc.txt", apple)
            + tar_file(b"folder/doc.txt", b"document body\n")
            + pax(sparse) + tar_file(b"GNUSparseFile.1/s", b"0123456789" * 3)
            + pax([(b"hdrcharset", b"BINARY"), (b"path", b"raw-\xff\xfe-name"),
                   (b"linkpath", b"raw-\xfd-target")])
            + tar_hdr(b"raw", typ=b"2", link=b"t") + TAR_END)


@seed("tar.valid__v7-ustar-concatenated-uu-bzip2")
def _():
    v7 = (tar_hdr(b"olddir/", typ=b"\0", mode=0o755, magic=b"")
          + tar_file(b"olddir/file", b"v7 file\n", typ=b"\0", magic=b"")
          + tar_hdr(b"olddir/hard", typ=b"1", link=b"olddir/file", magic=b"") + TAR_END)
    us = (tar_file(b"leaf.txt", TEXT, prefix=b"some/prefix/directory")
          + tar_hdr(b"chr", typ=b"3", dev=(1, 3)) + tar_hdr(b"blk", typ=b"4", dev=(8, 1))
          + tar_hdr(b"fifo", typ=b"6") + tar_file(b"contig", b"contiguous", typ=b"7")
          + TAR_END)
    packed = bz2.compress(v7 + us)
    lines = [binascii.b2a_uu(packed[i:i + 45]) for i in range(0, len(packed), 45)]
    return b"begin 644 seed.tar.bz2\n" + b"".join(lines) + b"`\nend\n"


@seed("tar.boundary__full-fields-base256-block-sizes")
def _():
    out = tar_file(b"n" * 100, b"", prefix=b"p" * 155)
    out += tar_file(b"s1", b"1")
    out += tar_file(b"s511", b"a" * 511)
    out += tar_file(b"s512", b"b" * 512)
    out += tar_file(b"s513", b"c" * 513)
    out += tar_hdr(b"octal-max", patch={100: b"7777777\0", 108: b"77777777",
                                        116: b"77777777", 136: b"777777777777"})
    out += tar_hdr(b"b256-max", magic=GNU, patch={
        108: base256((1 << 31) - 1, 8), 116: base256(1 << 31, 8),
        136: base256((1 << 63) - 1, 12)})
    out += tar_hdr(b"b256-negative", magic=GNU, patch={136: base256(-1, 12)})
    return out + TAR_END


@seed("tar.boundary__pax-length-digit-rollover")
def _():
    recs = [(b"a", b"")]
    recs += [(b"c", b"v" * n) for n in (3, 4, 5, 6, 92, 93, 94, 95, 991, 992, 993)]
    recs += [(b"mtime", b"-1.000000001"), (b"atime", b"9223372036854775807.999999999"),
             (b"ctime", b"0.0000000001"), (b"uid", b"0"),
             (b"gid", b"9223372036854775807"), (b"size", b"1")]
    return (pax(recs) + tar_hdr(b"pax-limits", 0) + pad512(b"Z")
            + pax([(b"path", b"q" * 512)]) + tar_file(b"q", b"") + TAR_END)


@seed("tar.semantic__sparse-map-disorder-bad-checksum")
def _():
    body = pad512(b"4\n2048\n100\n0\n200\n100\n300\n9000\n50\n") + b"m" * 300
    recs = [(b"GNU.sparse.major", b"1"), (b"GNU.sparse.minor", b"0"),
            (b"GNU.sparse.name", b"disordered"), (b"GNU.sparse.realsize", b"1000"),
            (b"size", str(len(body)).encode())]
    return (pax(recs) + tar_file(b"sp", body)
            + tar_file(b"hard-with-body", b"body of a hard link", typ=b"1", link=b"disordered")
            + tar_file(b"dir-with-body/", b"body of a directory", typ=b"5")
            + tar_file(b"bad-sum", b"data", badsum=True) + TAR_END)


@seed("tar.malformed__pax-records-broken")
def _():
    good = pax_rec(b"path", b"renamed")
    bodies = [
        good + b"12 noequals\n" + pax_rec(b"uid", b"7"),
        good + b"xx path=abc\n",
        pax_rec(b"mtime", b"12.ab") + b"14 path=nolineX",
        pax_rec(b"GNU.sparse.map", b"1,,x,5") + pax_rec(b"SCHILY.acl.access", b"user:::zz,,:"),
        pax_rec(b"LIBARCHIVE.xattr.%zz", b"!!!!") + b"3 \n",
    ]
    out = b""
    for i, b in enumerate(bodies):
        out += tar_file(b"PaxHeaders/bad", b, typ=b"x") + tar_file(b"file%d" % i, b"data")
    return out + tar_hdr(b"odd-type", typ=b"~") + TAR_END


@seed("tar.truncated__inside-sparse-extension")
def _():
    hdr, ext, _data = gnu_sparse()
    return tar_file(b"first", b"ok\n", magic=GNU) + hdr + ext[:200]


@seed("tar.oversized__pax-size-near-limit")
def _():
    return (tar_file(b"small", b"ok\n")
            + pax([(b"size", b"1152921504606846975"), (b"path", b"huge")])
            + tar_hdr(b"huge", 0) + pad512(b"only a little data"))


# -------------------------------------------------------------------- cpio

def newc(name, body=b"", mode=0o100644, ino=1, nlink=1, magic=b"070701",
         check=None, size=None, rdev=(0, 0), rawname=None):
    nm = rawname if rawname is not None else name + b"\0"
    if check is None:
        check = sum(body) & 0xFFFFFFFF if magic == b"070702" else 0
    f = [ino, mode, 1000, 1000, nlink, T0, len(body) if size is None else size,
         8, 1, rdev[0], rdev[1], len(nm), check]
    h = magic + b"".join(b"%08X" % v for v in f) + nm
    h += bytes(-len(h) % 4)
    return h + body + bytes(-len(body) % 4)


def newc_end(magic=b"070701"):
    return newc(b"TRAILER!!!", mode=0, ino=0, magic=magic)


def odc(name, body=b"", mode=0o100644, ino=1, nlink=1, size=None):
    nm = name + b"\0"
    return (b"070707" + b"%06o%06o%06o%06o%06o%06o%06o%011o%06o%011o" % (
        1, ino, mode, 1000, 1000, nlink, 0, T0, len(nm),
        len(body) if size is None else size) + nm + body)


def cpio_bin(name, body=b"", mode=0o100644, ino=1, nlink=1, end="<", size=None, rdev=0):
    nm = name + b"\0"
    size = len(body) if size is None else size
    h = struct.pack(end + "13H", 0o070707, 1, ino, mode, 1000, 1000, nlink, rdev,
                    T0 >> 16, T0 & 0xFFFF, len(nm), size >> 16, size & 0xFFFF)
    return h + nm + bytes(len(nm) % 2) + body + bytes(len(body) % 2)


def afio(name, body=b"", mode=0o100644, ino=1, mtime=T0):
    nm = name + b"\0"
    return (b"070727" + b"%08x%016xm%06o%08x%08x%08x%08x%016xn%04x%04x%04xs%016x:" % (
        1, ino, mode, 1000, 1000, 1, 0, mtime, len(nm), 0, 0, len(body)) + nm + body)


@seed("cpio.valid__rpm-gzip-crc-hardlinks")
def _():
    m = b"070702"
    arc = (newc(b"dir", mode=0o40755, ino=1, nlink=2, magic=m)
           + newc(b"dir/a", b"", ino=2, nlink=2, magic=m)
           + newc(b"dir/b", b"shared body\n", ino=2, nlink=2, magic=m)
           + newc(b"dir/link", b"a", mode=0o120777, ino=3, magic=m, check=0)
           + newc(b"dir/null", mode=0o20666, ino=4, magic=m, rdev=(1, 3)) + newc_end(m))
    lead = struct.pack(">4sBBHH66sHH16s", b"\xed\xab\xee\xdb", 3, 0, 0, 1,
                       b"seed-1.0-1", 1, 5, b"")

    def section(tag, value):
        return (b"\x8e\xad\xe8\x01" + bytes(4) + struct.pack(">II", 1, len(value))
                + struct.pack(">IIII", tag, 6, 0, 1) + value)

    return (lead + section(269, b"abcdefghijk\0") + bytes(4)
            + section(1000, b"seed\0\0\0\0") + gzip.compress(arc, mtime=0))


@seed("cpio.valid__old-binary-big-endian")
def _():
    return (cpio_bin(b"dir", mode=0o40755, ino=1, end=">")
            + cpio_bin(b"dir/odd", b"odd", ino=2, end=">")
            + cpio_bin(b"dir/sym", b"odd", mode=0o120777, ino=3, end=">")
            + cpio_bin(b"dir/tty", mode=0o20666, ino=4, end=">", rdev=0x0501)
            + cpio_bin(b"TRAILER!!!", mode=0, ino=0, end=">"))


@seed("cpio.boundary__afio-large-extreme-fields")
def _():
    return (afio(b"", b"", ino=0) + afio(b"z", b"", ino=(1 << 63) - 1)
            + afio(b"one", b"1", ino=1 << 63, mtime=(1 << 63) - 1)
            + afio(b"n" * 254, b"22", ino=(1 << 64) - 1, mtime=0)
            + afio(b"TRAILER!!!", mode=0, ino=0))


@seed("cpio.semantic__wrong-crc-conflicting-links")
def _():
    m = b"070702"
    return (newc(b"a", b"first body", ino=9, nlink=2, magic=m, check=0xDEADBEEF)
            + newc(b"b", b"a different, longer body", ino=9, nlink=2, magic=m, check=1)
            + newc(b"c", b"third", ino=9, nlink=2, magic=m)
            + newc(b"", b"nul in name", ino=10, magic=m, rawname=b"cut\0hidden/name\0")
            + newc(b"emptylink", b"", mode=0o120777, ino=11, magic=m)
            + newc(b"dir", b"dir body", mode=0o40755, ino=12, magic=m) + newc_end(m))


@seed("cpio.malformed__junk-between-newc-headers")
def _():
    bad = bytearray(newc(b"bad", b"bad hex", ino=3))
    bad[54:62] = b"00ZZ00!!"
    return (newc(b"good", b"good", ino=2) + b"junk0707010707junk070701xx" + bytes(6)
            + newc(b"resync", b"found again", ino=4) + bytes(bad)
            + newc(b"last", b"last", ino=5) + newc_end())


@seed("cpio.truncated__odc-inside-data")
def _():
    full = (odc(b"dir", mode=0o40755) + odc(b"sym", b"file", mode=0o120777, ino=2)
            + odc(b"file", TEXT * 3, ino=3))
    return full[:-90]


@seed("cpio.oversized__binary-le-max-filesize")
def _():
    return (cpio_bin(b"ok", b"fine", ino=1)
            + cpio_bin(b"huge", b"short data", ino=2, size=0xFFFFFFFF))


# ---------------------------------------------------------------------- ar

ARMAG = b"!<arch>\n"


def ar_member(name, body=b"", size=None, mode=b"100644", end=b"`\n"):
    size = len(body) if size is None else size
    h = (name.ljust(16) + b"%-12d%-6d%-6d" % (T0, 1000, 1000) + mode.ljust(8)
         + b"%-10d" % size + end)
    return h + body + (b"\n" if len(body) % 2 else b"")


@seed("ar.valid__gnu-symbols-and-long-names")
def _():
    n1 = b"a-very-long-member-name-one.o"
    n2 = b"another-very-long-member-name-two.o"
    table = n1 + b"/\n" + n2 + b"/\n"
    sym = struct.pack(">II", 1, 68) + b"main\0"
    return (ARMAG + ar_member(b"/", sym) + ar_member(b"//", table)
            + ar_member(b"/0", b"object one") + ar_member(b"/%d" % (len(n1) + 2), b"odd")
            + ar_member(b"short.o/", b"short object\n"))


@seed("ar.boundary__bsd-name-fills-member")
def _():
    return (ARMAG + ar_member(b"__.SYMDEF", bytes(8))
            + ar_member(b"#1/16", b"sixteen-chars-nm")
            + ar_member(b"#1/1", b"xY") + ar_member(b"#1/20", b"padded-name.o".ljust(20, b"\0") + b"B")
            + ar_member(b"#1/0", b"zero") + ar_member(b"exactly16chars.o", b""))


@seed("ar.semantic__gnu-name-offset-past-table")
def _():
    return (ARMAG + ar_member(b"//", b"only-one-long-name-here.o/\n")
            + ar_member(b"/5", b"middle of a name") + ar_member(b"/9999", b"no such name"))


@seed("ar.malformed__string-table-terminators")
def _():
    return (ARMAG + ar_member(b"first.o/", b"ok", mode=b"9z8")
            + ar_member(b"//", b"missing-slash.o\nno-newline.o/\\\n/")
            + ar_member(b"/0", b"x") + ar_member(b"bad-end/", b"x", end=b"'\r"))


@seed("ar.truncated__inside-bsd-name")
def _():
    full = ARMAG + ar_member(b"ok.o", b"ok") + ar_member(
        b"#1/40", b"a-bsd-name-that-is-cut-off-in-the-middle" + b"data")
    return full[:-25]


@seed("ar.oversized__bsd-name-and-size")
def _():
    return (ARMAG + ar_member(b"ok.o/", b"fine")
            + ar_member(b"#1/900000", b"tiny-name", size=9999999999))


# ------------------------------------------------------------------- mtree

def hx(alg, data=b"seed"):
    return hashlib.new(alg, data).hexdigest()


@seed("mtree.valid__set-unset-devices-digests")
def _():
    lines = [
        "#mtree", "# comment line", "",
        "/set type=file uid=1000 gid=1000 mode=0644 nlink=1 uname=user gname=user",
        ".               type=dir mode=0755 time=1600000000.5",
        "    plain\\040file size=12 time=1600000000.123456789 \\",
        "        md5digest=" + hashlib.md5(b"seed").hexdigest() + " \\",
        "        sha1digest=" + hashlib.sha1(b"seed").hexdigest(),
        "    digests     sha256=" + hx("sha256") + " sha384=" + hx("sha384")
        + " sha512=" + hx("sha512") + " rmd160=" + "ab" * 20 + " cksum=12345",
        "    sub         type=dir mode=u=rwx,go=rx",
        "        link    type=link link=../plain\\040file mode=0777",
        "        chr     type=char device=linux,1,3",
        "        blk     type=block device=netbsd,8,1",
        "        bsdos   type=char device=bsdos,1,2,3",
        "        raw     type=char device=0x0103 resdevice=freebsd,4,5 inode=77",
        "        fifo    type=fifo optional", "        sock    type=socket nochange",
        "    ..", "/unset uid gname", "    flagged     flags=uchg,nodump ignore", "..",
        "full/path/entry type=file size=0 contents=no/such/file", "",
    ]
    return "\n".join(lines).encode()


@seed("mtree.valid__netbsd-form-path-last")
def _():
    return (b"type=dir uid=0 gid=0 mode=0755 time=1600000000.0 .\n"
            b"type=dir uid=0 gid=0 mode=0755 time=1600000000.0 ./bin\n"
            b"type=file uid=0 gid=0 mode=0555 size=100 time=1600000000.0 ./bin/tool\n"
            b"type=link mode=0777 link=tool ./bin/alias\n"
            b"type=file uid=0 gid=0 mode=0444 size=5 ./bin/with\\040space\n"
            b"type=char device=sunos,3,4 mode=0600 ./tty\n")


@seed("mtree.boundary__integer-and-time-limits")
def _():
    return (b"#mtree\n"
            b"./t0 type=file time=0.0 size=0 uid=0 gid=0 mode=0\n"
            b"./t1 type=file time=-1.999999999 size=1 mode=07777\n"
            b"./t2 type=file time=9223372036854775807.999999999 uid=2147483647\n"
            b"./t3 type=file time=9223372036854775808.1000000000 uid=4294967296\n"
            b"./t4 type=file time=-9223372036854775808.0 gid=9223372036854775807\n"
            b"./t5 type=file time=-9223372036854775809 size=9223372036854775806\n"
            b"./t6 type=char device=native,4294967295,4294967295 mode=010000\n"
            b"./\\000\\377\\177 type=file nlink=0\n"
            b"./" + b"L" * 1023 + b" type=file\n./no-final-newline type=file")


@seed("mtree.semantic__duplicate-paths-conflict")
def _():
    return (b"#mtree\n..\n..\n/set type=dir mode=0755\n"
            b"./same type=file size=10 uid=1\n./same type=dir uid=2\n"
            b"./same type=link link=same size=99\n"
            b"./file type=file link=elsewhere device=linux,1,2\n"
            b"./chr type=char\n./lnk type=link\n"
            b"sub type=dir\nsub type=file\n..\n..\n..\n"
            b"./same/child type=file mode=0644 mode=0600 size=1 size=2\n"
            b"/unset all\n./typeless size=3\n")


@seed("mtree.malformed__bad-keywords-and-escapes")
def _():
    return (b"#mtree\n/set type=file mode=0644\n"
            b"./esc\\9\\08\\xzz\\ size=abc\n./digest md5=123 sha1=zzzz sha256=\n"
            b"./type type=spaceship\n./dev type=char device=linux,1\n"
            b"./dev2 type=char device=unknown,1,2\n./dev3 type=char device=bsdos,1,2,3,4\n"
            b"./time time=.5. mode=rwx uid= =value ===\n./unk frobnicate=1 x\n"
            b"./flags flags=\n\t \\\n\n./end type=\n")


@seed("mtree.truncated__inside-continued-keyword")
def _():
    return (b"#mtree\n/set type=file uid=0 mode=0644\n. type=dir\n"
            b"    whole size=4 time=1.0\n    cut size=100 \\\n"
            b"        time=1600000000.0 \\\n        sha256digest=0123456789abc\\")


@seed("mtree.oversized__huge-declared-sizes")
def _():
    return (b"#mtree\n/set type=file nlink=4294967295\n"
            b"./big size=9223372036854775807 inode=18446744073709551615\n"
            b"./bigger size=99999999999999999999999999 cksum=99999999999999999999\n"
            b"./dir type=dir size=1152921504606846976 nlink=99999999999\n")


# -------------------------------------------------------------------- warc

def warc(typ, body=b"", uri=None, ver=b"1.0", length=None,
         date=b"2020-09-13T12:26:40Z", extra=()):
    lines = [b"WARC/" + ver, b"WARC-Type: " + typ, b"WARC-Date: " + date,
             b"WARC-Record-ID: <urn:uuid:00000000-0000-4000-8000-000000000001>"]
    if uri is not None:
        lines.append(b"WARC-Target-URI: " + uri)
    lines += list(extra)
    lines.append(b"Content-Length: %d" % (len(body) if length is None else length))
    return b"\r\n".join(lines) + b"\r\n\r\n" + body + b"\r\n\r\n"


HTTP = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\n\r\n"
        b"<html></html>")


@seed("warc.valid__mixed-record-types")
def _():
    return (warc(b"warcinfo", b"software: seed\r\nformat: WARC File Format 1.0\r\n",
                 extra=[b"WARC-Filename: seed.warc", b"Content-Type: application/warc-fields"])
            + warc(b"request", b"GET / HTTP/1.1\r\n\r\n", b"http://example.com/index.html")
            + warc(b"response", HTTP, b"http://example.com/dir/index.html",
                   extra=[b"Content-Type: application/http; msgtype=response"])
            + warc(b"metadata", b"via: none\r\n", b"http://example.com/")
            + warc(b"resource", b"local file\n", b"file:///srv/data/file.txt",
                   extra=[b"Last-Modified: 2019-01-02T03:04:05Z"])
            + warc(b"conversion", b"text", b"https://example.com/x.txt"))


@seed("warc.valid__version-0-18-gzip-members")
def _():
    recs = [warc(b"warcinfo", b"software: seed\r\n", ver=b"0.18"),
            warc(b"resource", TEXT, b"ftp://example.com/pub/readme", ver=b"0.18"),
            warc(b"response", HTTP, b"https://example.com/a/b?c=d", ver=b"0.17")]
    return b"".join(gzip.compress(r, mtime=0) for r in recs)


@seed("warc.boundary__zero-and-one-byte-records")
def _():
    return (warc(b"warcinfo", b"", ver=b"0.12")
            + warc(b"resource", b"", b"file:///e", date=b"1970-01-01T00:00:00Z")
            + warc(b"resource", b"1", b"http://h/f", date=b"9999-12-31T23:59:59Z")
            + warc(b"resource", b"22", b"http://h/", date=b"2000-02-29T23:59:60Z")
            + warc(b"resource", b"333", b"file:///" + b"u" * 1024)
            + warc(b"response", b"", b"http://host-only"))


@seed("warc.semantic__length-shorter-than-body")
def _():
    return (warc(b"resource", b"same name", b"file:///dup", extra=[
                b"WARC-Type: response", b"Content-Length: 4",
                b"WARC-Target-URI: http://example.com/other",
                b"Last-Modified: 2038-01-19T03:14:08Z"], length=9)
            + warc(b"resource", b"body is longer than declared", b"file:///short", length=11)
            + warc(b"resource", b"never aligned", b"file:///lost"))


@seed("warc.malformed__bad-uri-then-bad-date")
def _():
    return (warc(b"resource", b"one", b"http://example.com/with space\tand tab")
            + warc(b"resource", b"two", b"no-scheme-here")
            + warc(b"resource", b"three", b"://x")
            + warc(b"unknown-type", b"four", b"file:///four")
            + warc(b"resource", b"five", b"file:///five",
                   extra=[b"Last-Modified: yesterday", b"NoColonHere", b": empty"])
            + warc(b"resource", b"six", b"file:///six", date=b"2020-13-45T99:00:00"))


@seed("warc.truncated__inside-second-header")
def _():
    first = warc(b"resource", b"complete", b"file:///complete")
    second = warc(b"response", HTTP, b"http://example.com/cut")
    return first + second[:95]


@seed("warc.oversized__content-length-near-int64-max")
def _():
    return (warc(b"resource", b"ok", b"file:///ok")
            + warc(b"resource", b"few bytes", b"file:///huge", length=(1 << 63) - 4))


# --------------------------------------------------------------------- lha

def crc16(data, crc=0):
    for b in data:
        crc ^= b
        for _i in range(8):
            crc = (crc >> 1) ^ (0xA001 if crc & 1 else 0)
    return crc


def put_pt(bw, lens, nbits, special):
    n = max(i for i, l in enumerate(lens) if l) + 1
    bw.put(n, nbits)
    i = 0
    while i < n:
        k = lens[i]
        i += 1
        if k <= 6:
            bw.put(k, 3)
        else:
            bw.put((1 << (k - 3)) - 2, k - 3)
        if i == special:
            while i < 6 and lens[i] == 0:
                i += 1
            bw.put(i - 3, 2)


def put_tree(bw, freq, nbits, special):
    """Write a small tree and return its codes (length 0 for a lone symbol)."""
    used = [i for i, f in enumerate(freq) if f]
    if len(used) < 2:
        s = used[0] if used else 0
        bw.put(0, nbits)
        bw.put(s, nbits)
        return {s: (0, 0)}
    lens = huff_lengths(freq)
    put_pt(bw, lens, nbits, special)
    return canon(lens)


LZH = {b"-lh5-": (13, 14, 4), b"-lh6-": (15, 16, 5), b"-lh7-": (16, 17, 5)}


def lzh(data, method):
    if not data:
        return b""
    wbits, np, pbits = LZH[method]
    toks = lz_tokens(data, 1 << wbits, 256)
    cf = [0] * 510
    pf = [0] * np
    for t in toks:
        if isinstance(t, tuple):
            cf[256 + t[0] - 3] += 1
            pf[(t[1] - 1).bit_length()] += 1
        else:
            cf[t] += 1
    bw = Bits()
    bw.put(len(toks), 16)
    used = [i for i, f in enumerate(cf) if f]
    if len(used) == 1:
        bw.put(0, 5)
        bw.put(0, 5)
        bw.put(0, 9)
        bw.put(used[0], 9)
        ccodes = {used[0]: (0, 0)}
    else:
        clens = huff_lengths(cf)
        n = used[-1] + 1
        items = []
        i = 0
        while i < n:
            if clens[i]:
                items.append((clens[i] + 2, 0, 0))
                i += 1
                continue
            run = 0
            while clens[i + run] == 0:
                run += 1
            i += run
            if run == 19:
                items.append((0, 0, 0))
                run = 18
            if run <= 2:
                items += [(0, 0, 0)] * run
            elif run <= 18:
                items.append((1, run - 3, 4))
            else:
                items.append((2, run - 20, 9))
        tf = [0] * 19
        for c, _e, _n in items:
            tf[c] += 1
        tcodes = put_tree(bw, tf, 5, 3)
        bw.put(n, 9)
        for c, extra, nb in items:
            bw.put(*tcodes[c])
            bw.put(extra, nb)
        ccodes = canon(clens)
    pcodes = put_tree(bw, pf, pbits, -1)
    for t in toks:
        if isinstance(t, tuple):
            bw.put(*ccodes[256 + t[0] - 3])
            pos = t[1] - 1
            p = pos.bit_length()
            bw.put(*pcodes[p])
            if p > 1:
                bw.put(pos, p - 1)
        else:
            bw.put(*ccodes[t])
    return bw.to_bytes()


def lha_pack(method, data):
    return lzh(data, method) if method in LZH else data


DOSTIME = ((40 << 9 | 9 << 5 | 13) << 16) | (12 << 11 | 26 << 5 | 20)


def lha0(name, data=b"", method=b"-lh0-", unix_mode=None):
    comp = lha_pack(method, data)
    h = (method + struct.pack("<IIIBBB", len(comp), len(data), DOSTIME, 0x20, 0, len(name))
         + name + struct.pack("<H", crc16(data)))
    if unix_mode is not None:
        h += b"U\0" + struct.pack("<IHHH", T0, unix_mode, 1000, 1000)
    return bytes([len(h), sum(h) & 255]) + h + comp


def ext_chain(exts, fmt):
    """Extended headers, starting with the size field of the first one."""
    w = struct.calcsize(fmt)
    out = b""
    for typ, body in exts:
        out += struct.pack(fmt, 1 + len(body) + w) + bytes([typ]) + body
    return out + struct.pack(fmt, 0)


def lha1(name, data=b"", method=b"-lh5-", exts=()):
    comp = lha_pack(method, data)
    chain = ext_chain(exts, "<H")
    h = (method + struct.pack("<IIIBBB", len(comp) + len(chain) - 2, len(data),
                              DOSTIME, 0x20, 1, len(name))
         + name + struct.pack("<H", crc16(data)) + b"U" + chain[:2])
    return bytes([len(h), sum(h) & 255]) + h + chain[2:] + comp


def lha23(level, data=b"", method=b"-lh5-", exts=(), comp=None, orig=None, crc=None):
    comp = lha_pack(method, data) if comp is None else comp
    orig = len(data) if orig is None else orig
    crc = crc16(data) if crc is None else crc
    fmt = "<H" if level == 2 else "<I"
    chain = ext_chain([(0, b"\0\0")] + list(exts), fmt)
    body = (method + struct.pack("<IIIBBH", len(comp), orig, T0, 0x20, level, crc) + b"U")
    if level == 2:
        total = 2 + len(body) + len(chain)
        tail = b""
        if total % 256 == 0:
            total += 1
            tail = b"\0"
        h = bytearray(struct.pack("<H", total) + body + chain + tail)
        pos = 27
    else:
        total = 2 + len(body) + 4 + len(chain)
        h = bytearray(struct.pack("<H", 4) + body + struct.pack("<I", total) + chain)
        pos = 33
    h[pos:pos + 2] = struct.pack("<H", crc16(h))
    return bytes(h) + comp


def filetime(t):
    return (t + 11644473600) * 10000000


@seed("lha.valid__level2-lh5-extended-headers")
def _():
    exts = [(0x01, b"readme.txt"), (0x02, b"docs\xffsub\xff"),
            (0x40, struct.pack("<H", 0x21)),
            (0x41, struct.pack("<QQQ", filetime(T0), filetime(T0 + 1), filetime(T0 + 2))),
            (0x46, struct.pack("<I", 65001)), (0x50, struct.pack("<H", 0o100640)),
            (0x51, struct.pack("<HH", 1000, 1001)), (0x52, b"user"), (0x53, b"user"),
            (0x54, struct.pack("<I", T0 + 3)), (0x3F, b"comment")]
    return (lha23(2, method=b"-lhd-", exts=[(0x02, b"docs\xff"),
                                            (0x50, struct.pack("<H", 0o40755))])
            + lha23(2, TEXT * 6 + bytes(range(64)), exts=exts) + b"\0")


@seed("lha.valid__level0-level1-lh6-lh7-symlink")
def _():
    return (lha0(b"stored.txt", b"stored data\n", unix_mode=0o100644)
            + lha0(b"dir\\packed.txt", TEXT * 4, method=b"-lh6-")
            + lha1(b"seven.txt", TEXT * 5 + b"tail", method=b"-lh7-",
                   exts=[(0x02, b"lvl1\xff"), (0x50, struct.pack("<H", 0o100600))])
            + lha1(b"", method=b"-lhd-", exts=[(0x01, b"link|seven.txt"),
                                                (0x50, struct.pack("<H", 0o120777))])
            + b"\0")


@seed("lha.boundary__level3-tiny-files-max-match")
def _():
    sizes = struct.pack("<QQ", 3, 3)
    return (lha23(3, b"", b"-lh0-", [(0x01, b"empty")])
            + lha23(3, b"1", b"-lh5-", [(0x01, b"one")])
            + lha23(3, b"a" * 257, b"-lh7-", [(0x01, b"match256")])
            + lha23(3, b"b" * 258, b"-lh6-", [(0x01, b"match257")])
            + lha23(3, b"s64", b"-lh0-", [(0x01, b"size64"), (0x42, sizes)])
            + lha23(2, b"pad", b"-lh0-", [(0x01, b"n" * 222)]) + b"\0")


@seed("lha.semantic__wrong-crc-and-original-size")
def _():
    good = lha23(2, TEXT * 2, exts=[(0x01, b"bad-crc")], crc=0x1234)
    longer = lha23(2, TEXT * 2, exts=[(0x01, b"longer")], orig=5000)
    shorter = lha23(2, TEXT * 2, exts=[(0x01, b"shorter")], orig=10)
    hdrcrc = bytearray(lha23(2, b"x", b"-lh0-", [(0x01, b"header-crc")]))
    hdrcrc[27] ^= 0x55
    return good + shorter + longer + bytes(hdrcrc) + b"\0"


@seed("lha.malformed__oversubscribed-huffman-table")
def _():
    bw = Bits()
    bw.put(8, 16)
    bw.put(5, 5)
    for v in (1, 0, 0):
        bw.put(v, 3)
    bw.put(0, 2)
    bw.put(1, 3)
    bw.put(1, 3)
    bw.put(0x155, 9)
    comp = bw.to_bytes() + b"\xa5" * 16
    return (lha0(b"ok", b"ok") + lha23(2, b"", b"-lh5-", [(0x01, b"broken")],
                                        comp=comp, orig=64) + b"\0")


@seed("lha.truncated__inside-lh6-data")
def _():
    data = b"".join(b"%d squared is %d\n" % (i, i * i) for i in range(60))
    full = lha1(b"cut.txt", data, method=b"-lh6-", exts=[(0x02, b"d\xff")])
    return full[:-len(lzh(data, b"-lh6-")) // 2]


@seed("lha.oversized__64-bit-size-header")
def _():
    big = struct.pack("<QQ", 1 << 62, 1 << 62)
    return (lha0(b"ok", b"ok")
            + lha23(2, b"short", b"-lh0-", [(0x01, b"huge"), (0x42, big)],
                    orig=0xFFFFFFFF))


# --------------------------------------------------------------------- cab

def cab_sum(data, seed_value=0):
    s = seed_value
    full = len(data) & ~3
    for (v,) in struct.iter_unpack("<I", data[:full]):
        s ^= v
    rest = data[full:]
    if rest:
        s ^= int.from_bytes(rest, "big")
    return s


def cfdata(comp, uncomp, reserve=b"", badsum=False):
    tail = struct.pack("<HH", len(comp), uncomp) + reserve
    s = cab_sum(tail, cab_sum(comp))
    if badsum:
        s ^= 0x01020304
    return struct.pack("<I", s) + tail + comp


def cab(folders, files, reserve=None, prev=None, nxt=None, cab_size=None, ndata=None):
    """folders: [(type, [(compressed, uncompressed size), ...])]
    files: [(name, size, offset, folder, attributes)]"""
    flags = (1 if prev else 0) | (2 if nxt else 0) | (4 if reserve else 0)
    rh, rf, rd = reserve or (0, 0, 0)
    opt = b""
    if reserve:
        opt += struct.pack("<HBB", rh, rf, rd) + b"H" * rh
    for pair in (prev, nxt):
        if pair:
            opt += pair[0] + b"\0" + pair[1] + b"\0"
    fbytes = b""
    for name, size, off, idx, attr in files:
        fbytes += struct.pack("<IIHHHH", size, off, idx, DOSTIME >> 16,
                              DOSTIME & 0xFFFF, attr) + name + b"\0"
    files_off = 36 + len(opt) + len(folders) * (8 + rf)
    pos = files_off + len(fbytes)
    fold = b""
    blob = b""
    for ctype, blocks in folders:
        fold += struct.pack("<IHH", pos + len(blob),
                            len(blocks) if ndata is None else ndata, ctype) + b"F" * rf
        for block in blocks:
            blob += cfdata(block[0], block[1], b"D" * rd, badsum=len(block) > 2)
    total = pos + len(blob)
    head = struct.pack("<4sIIIIIBBHHHHH", b"MSCF", 0, total if cab_size is None else cab_size,
                       0, files_off, 0, 3, 1, len(folders), len(files), flags, 0x1234,
                       1 if prev else 0)
    return head + opt + fold + fbytes + blob


def mszip(data):
    blocks = []
    for i in range(0, len(data), 32768):
        chunk = data[i:i + 32768]
        if i:
            c = zlib.compressobj(9, zlib.DEFLATED, -15, 9, zlib.Z_DEFAULT_STRATEGY,
                                 data[i - 32768:i])
        else:
            c = zlib.compressobj(9, zlib.DEFLATED, -15)
        blocks.append((b"CK" + c.compress(chunk) + c.flush(), len(chunk)))
    return blocks


ALIGNED_LENS = [1, 2, 3, 4, 5, 6, 7, 7]


def lzx_lens(bw, new, old):
    """Write code lengths as deltas, through a pre-tree."""
    items = []
    i = 0
    while i < len(new):
        run = 0
        while i + run < len(new) and new[i + run] == 0 and run < 51:
            run += 1
        if run >= 20:
            items.append((18, run - 20, 5))
            i += run
        elif run >= 4:
            items.append((17, run - 4, 4))
            i += run
        else:
            items.append(((old[i] - new[i]) % 17, 0, 0))
            i += 1
    freq = [0] * 20
    freq[0] = freq[1] = 1
    for c, _e, _n in items:
        freq[c] += 1
    lens = huff_lengths(freq)
    for l in lens:
        bw.put(l, 4)
    codes = canon(lens)
    for c, extra, nb in items:
        bw.put(*codes[c])
        bw.put(extra, nb)


def lzx(blocks, window_bits, e8_size=0):
    """blocks: [(1 verbatim | 2 aligned | 3 uncompressed, data)], one frame."""
    slots = {15: 30, 16: 32, 17: 34, 18: 36, 19: 38, 20: 42, 21: 50}[window_bits]
    foot = [0 if s < 4 else min(17, s // 2 - 1) for s in range(slots)]
    base = [0]
    for f in foot:
        base.append(base[-1] + (1 << f))

    def flush(b):
        raw = bytearray(b.to_bytes(16))
        raw[0::2], raw[1::2] = raw[1::2], raw[0::2]
        return bytes(raw)

    out = b""
    bw = Bits()
    bw.put(1 if e8_size else 0, 1)
    if e8_size:
        bw.put(e8_size, 32)
    old_main = [0] * (256 + slots * 8)
    old_len = [0] * 249
    rep = [1, 1, 1]
    for typ, data in blocks:
        bw.put(typ, 3)
        bw.put(len(data), 24)
        if typ == 3:
            bw.put(0, 16 - bw.n % 16)
            out += flush(bw) + struct.pack("<3I", *rep) + data + bytes(len(data) % 2)
            bw = Bits()
            continue
        ops = []
        mf = [0] * len(old_main)
        lf = [0] * 249
        mf[0] = mf[1] = lf[0] = lf[1] = 1
        for t in lz_tokens(data, (1 << window_bits) - 3, 257):
            if not isinstance(t, tuple):
                ops.append((t, None, 0, 0))
                mf[t] += 1
                continue
            n, dist = t
            if dist == rep[0]:
                slot = 0
                extra = 0
            else:
                rep = [dist, rep[0], rep[1]]
                slot = max(s for s in range(slots) if base[s] <= dist + 2)
                extra = dist + 2 - base[slot]
            sym = 256 + slot * 8 + min(n - 2, 7)
            lsym = n - 9 if n - 2 >= 7 else None
            mf[sym] += 1
            if lsym is not None:
                lf[lsym] += 1
            ops.append((sym, lsym, extra, foot[slot]))
        if typ == 2:
            for l in ALIGNED_LENS:
                bw.put(l, 3)
        main = huff_lengths(mf)
        lens = huff_lengths(lf)
        lzx_lens(bw, main[:256], old_main[:256])
        lzx_lens(bw, main[256:], old_main[256:])
        lzx_lens(bw, lens, old_len)
        old_main, old_len = main, lens
        mc, lc, ac = canon(main), canon(lens), canon(ALIGNED_LENS)
        for sym, lsym, extra, nb in ops:
            bw.put(*mc[sym])
            if lsym is not None:
                bw.put(*lc[lsym])
            if typ == 2 and nb >= 3:
                bw.put(extra >> 3, nb - 3)
                bw.put(*ac[extra & 7])
            else:
                bw.put(extra, nb)
    return out + flush(bw)


def lzx_type(window_bits):
    return 3 | window_bits << 8


@seed("cab.valid__stored-two-folders-reserve")
def _():
    a, b, c = b"first file\n", b"second file, same folder\n", b"other folder"
    return cab([(0, [(a + b[:5], len(a) + 5), (b[5:], len(b) - 5)]), (0, [(c, len(c))])],
               [(b"a.txt", len(a), 0, 0, 0x20), (b"dir\\b.txt", len(b), len(a), 0, 0x21),
                (b"caf\xc3\xa9.txt", len(c), 0, 1, 0xA0)], reserve=(20, 4, 8))


@seed("cab.valid__mszip-two-blocks-shared-window")
def _():
    data = (TEXT * 520)[:33500]
    return cab([(1, mszip(data))],
               [(b"one.txt", 100, 0, 0, 0x20), (b"big.txt", 33000, 100, 0, 0x20),
                (b"run.exe", 400, 33100, 0, 0x60)])


@seed("cab.valid__lzx-verbatim-e8-translation")
def _():
    code = b"".join(b"\x55\x8b\xec\xe8" + struct.pack("<i", 4000 - i * 16)
                    + b"\x83\xc4\x08\x5d\xc3\x90\x90\x90" for i in range(40))
    data = code + TEXT * 4
    return cab([(lzx_type(15), [(lzx([(1, data)], 15, e8_size=len(data)), len(data))])],
               [(b"code.bin", len(code), 0, 0, 0x20),
                (b"text.txt", len(data) - len(code), len(code), 0, 0x20)])


@seed("cab.valid__lzx-aligned-uncompressed-mix")
def _():
    a = b"".join(b"line %d of the aligned block\n" % (i * 7) for i in range(50))
    b = bytes(range(101))
    c = TEXT * 3 + b"closing verbatim block"
    data = a + b + c
    comp = lzx([(2, a), (3, b), (1, c)], 17)
    return cab([(lzx_type(17), [(comp, len(data))])],
               [(b"mixed.bin", len(data), 0, 0, 0x20)])


@seed("cab.boundary__mszip-block-exactly-32768")
def _():
    data = b"\0" * 32767 + b"E" + b"L"
    return cab([(1, mszip(data))],
               [(b"empty", 0, 0, 0, 0x20), (b"almost", 32767, 0, 0, 0x20),
                (b"edge", 1, 32767, 0, 0x20), (b"last", 1, 32768, 0, 0x20)])


@seed("cab.boundary__continued-folders-255-char-names")
def _():
    return cab([(0, [(b"from previous", 13)]), (0, [(b"to next", 7)])],
               [(b"prev.txt", 13, 0, 0xFFFD, 0x20), (b"n" * 255, 7, 0, 0xFFFE, 0x20)],
               prev=(b"p" * 255, b"d"), nxt=(b"next.cab", b"D" * 255))


@seed("cab.semantic__sizes-disagree-bad-checksum")
def _():
    body = b"only thirty-two bytes are here.\n"
    return cab([(0, [(body, len(body), "bad")]), (1, [(mszip(TEXT)[0][0], len(TEXT) + 40)])],
               [(b"in.txt", 10, 0, 0, 0x20), (b"past-end.txt", 500, 10, 0, 0x20),
                (b"mszip-short.txt", len(TEXT) + 40, 0, 1, 0x20)], cab_size=64)


@seed("cab.malformed__mszip-signature-missing")
def _():
    good = mszip(TEXT)[0]
    bad = b"CX" + good[0][2:]
    return cab([(0, [(b"fine", 4)]), (1, [good, (bad, len(TEXT))]),
                (0x0002, [(b"quantum?", 8)])],
               [(b"ok.txt", 4, 0, 0, 0x20), (b"good.txt", len(TEXT), 0, 1, 0x20),
                (b"bad.txt", len(TEXT), len(TEXT), 1, 0x20),
                (b"quantum.txt", 8, 0, 2, 0x20)])


@seed("cab.truncated__inside-lzx-trees")
def _():
    data = TEXT * 8
    comp = lzx([(2, data)], 16)
    full = cab([(lzx_type(16), [(comp, len(data))])], [(b"cut.txt", len(data), 0, 0, 0x20)])
    return full[:len(full) - len(comp) + 40]


@seed("cab.oversized__max-file-size-and-block-count")
def _():
    return cab([(lzx_type(21), [(lzx([(3, b"tiny payload")], 21), 12)])],
               [(b"huge.bin", 0x7FFF8000, 0, 0, 0x20)], cab_size=0xFFFFFFFF, ndata=0xFFFF)


# -------------------------------------------------------------------- main

def main():
    if len(sys.argv) != 2:
        print("usage: generate.py OUTPUT_DIR", file=sys.stderr)
        return 2
    written = 0
    for name, fn in SEEDS:
        try:
            data = fn()
            if len(data) >= 65536:
                raise ValueError("seed is too large: %d bytes" % len(data))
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