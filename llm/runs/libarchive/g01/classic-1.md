```python
#!/usr/bin/env python3
"""Generate libarchive fuzzing seeds. Usage: gen.py <existing-empty-directory>"""
import gzip
import heapq
import os
import struct
import sys
import zlib

SEEDS = []
MTIME = 1700000000


def seed(name):
    def deco(fn):
        SEEDS.append((name, fn))
        return fn
    return deco


# --------------------------------------------------------------------------
# Shared helpers
# --------------------------------------------------------------------------
WORDS = (b"archive header window folder block entry sparse offset length table "
         b"symbol stream record volume checksum literal match distance").split()


def prose(n, state=12345):
    out = bytearray()
    while len(out) < n:
        state = (state * 1103515245 + 12345) & 0x7FFFFFFF
        out += WORDS[(state >> 16) % len(WORDS)]
        out += b"\n" if (state >> 8) % 11 == 0 else b" "
    return bytes(out[:n])


def noise(n, state=99):
    out = bytearray()
    for _ in range(n):
        state = (state * 1103515245 + 12345) & 0x7FFFFFFF
        out.append((state >> 16) & 0xFF)
    return bytes(out)


def pad(data, n, fill=b"\0"):
    return data + fill * (-len(data) % n)


class Bits:
    """MSB-first bit writer."""

    def __init__(self):
        self.parts = []
        self.count = 0

    def put(self, value, n):
        if n:
            self.parts.append(format(value, "0%db" % n))
            self.count += n

    def take(self, align=8):
        self.put(0, -self.count % align)
        s = "".join(self.parts)
        self.parts = []
        self.count = 0
        return int(s, 2).to_bytes(len(s) // 8, "big") if s else b""


def lz_tokens(data, window, start=0, end=None, max_len=256):
    """Greedy LZ77: literals are ints, matches are (length, distance)."""
    data = data[:end]
    n = len(data)
    last = {}

    def note(p):
        if p + 3 <= n:
            last[data[p:p + 3]] = p

    for p in range(start):
        note(p)
    out = []
    i = start
    while i < n:
        j = last.get(data[i:i + 3]) if i + 3 <= n else None
        if j is not None and i - j <= window:
            length = 3
            while (length < max_len and i + length < n
                   and data[j + length] == data[i + length]):
                length += 1
            out.append((length, i - j))
            for p in range(i, i + length):
                note(p)
            i += length
        else:
            out.append(data[i])
            note(i)
            i += 1
    return out


def code_lengths(freq, limit, fill=False):
    freq = {s: f for s, f in freq.items() if f}
    if fill and len(freq) == 1:
        freq[1 if 0 in freq else 0] = 1
    if not freq:
        return {}
    if len(freq) == 1:
        return {s: 0 for s in freq}
    while True:
        lens = dict.fromkeys(freq, 0)
        heap = [(f, s, (s,)) for s, f in freq.items()]
        heapq.heapify(heap)
        while len(heap) > 1:
            a = heapq.heappop(heap)
            b = heapq.heappop(heap)
            for s in a[2] + b[2]:
                lens[s] += 1
            heapq.heappush(heap, (a[0] + b[0], min(a[1], b[1]), a[2] + b[2]))
        if max(lens.values()) <= limit:
            return lens
        freq = {s: (f + 1) // 2 for s, f in freq.items()}


def canonical(lens):
    codes = {}
    code = prev = 0
    for length, s in sorted((v, k) for k, v in lens.items()):
        code <<= length - prev
        codes[s] = (code, length)
        code += 1
        prev = length
    return codes


def tally(items):
    freq = {}
    for s in items:
        freq[s] = freq.get(s, 0) + 1
    return freq


# --------------------------------------------------------------------------
# tar
# --------------------------------------------------------------------------
USTAR = b"ustar\x0000"
GNU = b"ustar  \0"


def tar_num(v, width):
    if 0 <= v < 8 ** (width - 1):
        return b"%0*o\0" % (width - 1, v)
    if v < 0:
        return (v + (1 << (8 * width))).to_bytes(width, "big")
    b = bytearray(v.to_bytes(width, "big"))
    b[0] |= 0x80
    return bytes(b)


def tar_hdr(name, size=0, typ=b"0", mode=0o644, uid=1000, gid=1000,
            mtime=MTIME, link=b"", magic=USTAR, dev=None, prefix=b"", raw=None):
    h = bytearray(512)

    def at(off, b):
        h[off:off + len(b)] = b

    at(0, name[:100])
    at(100, tar_num(mode, 8))
    at(108, tar_num(uid, 8))
    at(116, tar_num(gid, 8))
    at(124, tar_num(size, 12))
    at(136, tar_num(mtime, 12))
    at(156, typ)
    at(157, link[:100])
    if magic:
        at(257, magic)
        at(265, b"user")
        at(297, b"user")
        if dev:
            at(329, tar_num(dev[0], 8))
            at(337, tar_num(dev[1], 8))
        at(345, prefix[:155])
    for off, b in (raw or {}).items():
        at(off, b)
    at(148, b" " * 8)
    at(148, b"%06o\0 " % sum(h))
    return bytes(h)


def tar_file(name, data, **kw):
    return tar_hdr(name, len(data), **kw) + pad(data, 512)


def pax_rec(key, value):
    body = b" " + key + b"=" + value + b"\n"
    n = len(body) + 1
    while len(b"%d" % n) + len(body) != n:
        n = len(b"%d" % n) + len(body)
    return b"%d" % n + body


def pax(records, typ=b"x"):
    data = b"".join(pax_rec(k, v) for k, v in records)
    return tar_file(b"PaxHeaders/entry", data, typ=typ)


TAR_END = bytes(1024)


@seed("tar.valid__v7-concatenated-ustar-types-mac-metadata")
def _():
    v7 = (tar_hdr(b"old/", typ=b"\0", mode=0o755, magic=b"")
          + tar_file(b"old/file", b"seventh edition\n", typ=b"\0", magic=b"")
          + tar_hdr(b"old/hard", typ=b"1", link=b"old/file", magic=b""))
    finder = b"TEXTttxt" + bytes(24)
    apple = (struct.pack(">II16sH", 0x00051607, 0x00020000,
                         b"Mac OS X        ", 1)
             + struct.pack(">III", 9, 38, 32) + finder)
    ustar = (tar_hdr(b"sub/", typ=b"5", mode=0o755, prefix=b"a/long/prefix")
             + tar_file(b"._doc.txt", apple)
             + tar_file(b"doc.txt", b"with resource data\n")
             + tar_hdr(b"sym", typ=b"2", link=b"doc.txt", mode=0o777)
             + tar_hdr(b"chr", typ=b"3", dev=(1, 3))
             + tar_hdr(b"blk", typ=b"4", dev=(8, 1))
             + tar_hdr(b"fifo", typ=b"6")
             + tar_file(b"contig", b"contiguous", typ=b"7"))
    return v7 + TAR_END + ustar + TAR_END


@seed("tar.valid__gnu-longname-longlink-label-base256")
def _():
    name = b"deep/" * 30 + b"file-with-a-long-name.txt"
    target = b"target/" * 20 + b"end"
    longlink = b"././@LongLink"
    return (tar_hdr(b"VolumeLabel", typ=b"V", magic=GNU)
            + tar_file(longlink, name + b"\0", typ=b"L", magic=GNU)
            + tar_file(name, b"long name body\n", magic=GNU,
                       uid=0x12345678, gid=0x7FFFFFF0, mtime=-86400)
            + tar_file(longlink, target + b"\0", typ=b"K", magic=GNU)
            + tar_file(longlink, name + b".lnk\0", typ=b"L", magic=GNU)
            + tar_hdr(name, typ=b"2", link=target, magic=GNU)
            + tar_file(b"dump/", b"Yfile\0Nother\0\0", typ=b"D", magic=GNU)
            + TAR_END)


def gnu_sparse_entry(off, size):
    return tar_num(off, 12) + tar_num(size, 12)


@seed("tar.valid__gnu-old-sparse-extended-map")
def _():
    chunks = [(i * 4096, 512) for i in range(6)] + [(6 * 4096, 100)]
    stored = b"".join(bytes([65 + i]) * n for i, (_, n) in enumerate(chunks))
    first = b"".join(gnu_sparse_entry(*c) for c in chunks[:4])
    ext = b"".join(gnu_sparse_entry(*c) for c in chunks[4:])
    raw = {345: tar_num(MTIME + 1, 12), 357: tar_num(MTIME + 2, 12),
           386: first, 482: b"\1", 483: tar_num(6 * 4096 + 100, 12)}
    return (tar_hdr(b"sparse.bin", len(stored), typ=b"S", magic=GNU, raw=raw)
            + ext.ljust(512, b"\0") + pad(stored, 512)
            + tar_file(b"after", b"next entry\n", magic=GNU) + TAR_END)


@seed("tar.valid__pax-sparse-1-0-xattr-acl-global")
def _():
    smap = pad(b"2\n1024\n512\n4096\n10\n", 512)
    body = smap + b"x" * 512 + b"0123456789"
    recs = [
        (b"GNU.sparse.major", b"1"), (b"GNU.sparse.minor", b"0"),
        (b"GNU.sparse.name", b"real/sparse-name"),
        (b"GNU.sparse.realsize", b"4106"),
        (b"mtime", b"1700000000.123456789"), (b"atime", b"1700000001.5"),
        (b"ctime", b"1700000002.25"),
        (b"LIBARCHIVE.creationtime", b"1600000000.75"),
        (b"uid", b"3000000"), (b"gid", b"3000001"),
        (b"uname", "us\u00e9r".encode()), (b"gname", b"group"),
        (b"SCHILY.dev", b"2049"), (b"SCHILY.ino", b"77"),
        (b"SCHILY.nlink", b"1"), (b"SCHILY.fflags", b"nodump"),
        (b"SCHILY.acl.access",
         b"user::rw-,user:lp:r--:7,group::r--,mask::r--,other::r--"),
        (b"SCHILY.xattr.user.one", b"bin\0ary"),
        (b"LIBARCHIVE.xattr.user.two%20x", b"aGVsbG8gd29ybGQ"),
        (b"RHT.security.selinux", b"system_u:object_r:etc_t:s0"),
    ]
    nfs4 = [
        (b"path", "caf\u00e9/\u65e5\u672c".encode()),
        (b"SCHILY.acl.ace",
         b"owner@:rwxp--aARWcCos:-------:allow,everyone@:r-----a-R-c--s:-------:allow"),
        (b"LIBARCHIVE.symlinktype", b"file"), (b"linkpath", b"real/target"),
    ]
    return (pax([(b"comment", b"global"), (b"gname", b"everyone")], b"g")
            + pax(recs) + tar_file(b"GNUSparseFile.0/x", body)
            + pax(nfs4) + tar_hdr(b"short", typ=b"2", link=b"t") + TAR_END)


@seed("tar.boundary__full-name-fields-block-edge-sizes")
def _():
    out = tar_hdr(b"n" * 100, 0, prefix=b"p" * 155, uid=0o7777777,
                  gid=0o7777777, mtime=0o77777777777, mode=0o7777)
    for n in (1, 511, 512, 513):
        out += tar_file(b"size-%d" % n, b"s" * n)
    out += tar_hdr(b"l" * 99, typ=b"2", link=b"k" * 100, mtime=0)
    return out + TAR_END


@seed("tar.boundary__pax-record-length-digits-sparse-0-1")
def _():
    recs = [(b"comment", b"c" * n) for n in (0, 86, 87, 88, 985, 986, 987)]
    recs += [(b"mtime", b"9223372036854775807.999999999"),
             (b"atime", b"-9223372036854775807"),
             (b"uid", b"9223372036854775807"), (b"gid", b"0")]
    sparse = [(b"GNU.sparse.size", b"2049"), (b"GNU.sparse.numblocks", b"4"),
              (b"GNU.sparse.name", b"zero-blocks"),
              (b"GNU.sparse.map", b"0,0,512,1,1024,0,2048,1")]
    return (pax(recs) + tar_file(b"digits", b"d")
            + pax(sparse) + tar_file(b"GNUSparseFile.0/z", b"ab") + TAR_END)


@seed("tar.semantic__pax-sparse-0-0-overlapping-map")
def _():
    recs = [(b"GNU.sparse.size", b"1000"), (b"GNU.sparse.numblocks", b"7")]
    for off, n in ((2048, 512), (0, 1024), (512, 1024), (4096, 10)):
        recs += [(b"GNU.sparse.offset", b"%d" % off),
                 (b"GNU.sparse.numbytes", b"%d" % n)]
    recs += [(b"hdrcharset", b"BINARY"), (b"path", b"bad\xff\xfeutf8")]
    return (tar_file(b"first", b"first\n")
            + tar_file(b"hard-with-body", b"hardlink body\n", typ=b"1",
                       link=b"first")
            + pax(recs) + tar_file(b"overlap", b"o" * 1536)
            + tar_file(b"last", b"end") + TAR_END)


@seed("tar.malformed__pax-records-and-bad-octal")
def _():
    good = pax_rec(b"path", b"renamed")
    bad = (good + pax_rec(b"mtime", b"12x.9z") + pax_rec(b"", b"nokey")
           + pax_rec(b"LIBARCHIVE.xattr.user.b", b"!!not*base64")
           + pax_rec(b"SCHILY.acl.access", b"user:::::rwx,,bogus")
           + b"12 noequals\n" + b"9x path=q\n")
    return (tar_file(b"ok", b"ok\n")
            + tar_file(b"PaxHeaders/bad", bad, typ=b"x")
            + tar_file(b"victim", b"data")
            + tar_hdr(b"octal", raw={100: b"00z9 !\0\0", 108: b"-1     \0",
                                     136: b"99999999999\0"})
            + tar_hdr(b"type", typ=b"~") + TAR_END)


@seed("tar.truncated__solaris-holesdata-cut-in-data")
def _():
    head = pax([(b"SUN.holesdata", b" 512 2560 3072"),
                (b"path", b"solaris-sparse")], b"X")
    return (tar_file(b"before", b"complete\n") + head
            + tar_file(b"s", prose(2048)))[:-1348]


@seed("tar.oversized__pax-size-and-base256-size")
def _():
    return (tar_file(b"small", b"tiny\n")
            + pax([(b"size", b"4611686018427387904"), (b"path", b"huge")])
            + tar_hdr(b"huge", 1 << 62, magic=USTAR) + prose(700))


# --------------------------------------------------------------------------
# cpio
# --------------------------------------------------------------------------
def newc(name, data=b"", mode=0o100644, ino=1, nlink=1, crc=False,
         rdev=(0, 0), size=None, namesize=None):
    name += b"\0"
    fields = (ino, mode, 1000, 1000, nlink, MTIME,
              len(data) if size is None else size, 8, 1, rdev[0], rdev[1],
              len(name) if namesize is None else namesize,
              sum(data) & 0xFFFFFFFF if crc else 0)
    head = (b"070702" if crc else b"070701") + b"".join(
        b"%08x" % f for f in fields)
    return pad(head + name, 4) + pad(data, 4)


def odc(name, data=b"", mode=0o100644, ino=1, nlink=1, rdev=0, size=None):
    name += b"\0"
    return (b"070707" + b"".join(b"%06o" % f for f in (
        0o1001, ino, mode, 1000, 1000, nlink, rdev))
        + b"%011o%06o%011o" % (MTIME, len(name),
                               len(data) if size is None else size)
        + name + data)


def afio(name, data=b"", mode=0o100644, ino=1):
    name += b"\0"
    return (b"070727%08x%016xm%06o%08x%08x%08x%08x%016xn%04x%04x%04xs%016x:"
            % (0x801, ino, mode, 1000, 1000, 1, 0, MTIME, len(name), 0, 0,
               len(data)) + name + data)


def bincpio(name, data=b"", mode=0o100644, ino=1, nlink=1, e="<", uid=1000):
    name += b"\0"
    head = struct.pack(e + "13H", 0o070707, 0x801, ino, mode, uid, uid, nlink,
                       0, MTIME >> 16, MTIME & 0xFFFF, len(name),
                       len(data) >> 16, len(data) & 0xFFFF)
    return head + pad(name, 2) + pad(data, 2)


@seed("cpio.valid__newc-crc-hardlinks-symlink-device")
def _():
    return (newc(b"dir", mode=0o40755, ino=2, nlink=2)
            + newc(b"dir/link-a", ino=3, nlink=2)
            + newc(b"dir/link-b", b"shared body\n", ino=3, nlink=2)
            + newc(b"sym", b"dir/link-a", mode=0o120777, ino=4)
            + newc(b"null", mode=0o20666, ino=5, rdev=(1, 3))
            + newc(b"checked", prose(101), ino=6, crc=True)
            + newc(b"TRAILER!!!", ino=0, mode=0))


@seed("cpio.valid__rpm-gzip-odc-and-afio-large")
def _():
    inner = (odc(b"./usr", mode=0o40755, ino=2, nlink=2)
             + odc(b"./usr/file", b"packaged file\n", ino=3)
             + odc(b"./usr/link", b"file", mode=0o120777, ino=4)
             + afio(b"./usr/large-inode", b"afio body\n", ino=0x123456789)
             + odc(b"TRAILER!!!", mode=0, ino=0))
    lead = (b"\xed\xab\xee\xdb\x03\x00" + struct.pack(">HH", 0, 1)
            + b"pkg-1.0-1".ljust(66, b"\0") + struct.pack(">HH", 1, 5)
            + bytes(16))

    def section(tag, store):
        return (b"\x8e\xad\xe8\x01" + bytes(4)
                + struct.pack(">II", 1, len(store))
                + struct.pack(">IIII", tag, 6, 0, 1) + store)

    return (lead + pad(section(1000, b"signature\0"), 8)
            + section(1000, b"pkg\0") + gzip.compress(inner, 9, mtime=0))


@seed("cpio.boundary__binary-le-name-and-size-parity")
def _():
    return (bincpio(b"a", b"", ino=1, uid=0)
            + bincpio(b"ab", b"1", ino=2, uid=65535)
            + bincpio(b"n" * 255, b"22", ino=65535, nlink=65535)
            + bincpio(b"n" * 256, b"333", ino=0, nlink=0)
            + bincpio(b"", b"", ino=5)
            + bincpio(b"TRAILER!!!", ino=0, mode=0))


@seed("cpio.semantic__odc-conflicting-hardlinks-dir-with-data")
def _():
    return (odc(b"one", b"first version", ino=9, nlink=2)
            + odc(b"two", b"a different and longer version", ino=9, nlink=2)
            + odc(b"three", b"", ino=9, nlink=2)
            + odc(b"dir", b"directory body", mode=0o40755, ino=10)
            + odc(b"name\0hidden-tail", b"x", ino=11)
            + odc(b"sym", b"target\0rest", mode=0o120777, ino=12)
            + odc(b"TRAILER!!!", b"trailer data", mode=0, ino=0))


@seed("cpio.malformed__newc-resync-over-garbage")
def _():
    broken = bytearray(newc(b"broken", b"lost", ino=2))
    broken[14:22] = b"00zz81a4"
    return (newc(b"good", b"good\n") + b"garbage07070" + b"0707010707"
            + bytes(broken) + newc(b"resynced", b"found\n", ino=3)
            + b"\xff" * 13 + newc(b"no-trailer", b"end", ino=4))


@seed("cpio.truncated__binary-be-cut-in-data")
def _():
    return (bincpio(b"whole", b"complete", e=">")
            + bincpio(b"partial", prose(400), ino=2, e=">"))[:-250]


@seed("cpio.oversized__newc-four-gigabyte-file")
def _():
    return (newc(b"small", b"small") + newc(b"huge", prose(200), ino=2,
                                            size=0xFFFFFFF0))


# --------------------------------------------------------------------------
# ar
# --------------------------------------------------------------------------
def ar_member(name, data, size=None, mode=b"100644", fmag=b"`\n"):
    n = len(data) if size is None else size
    return (b"%-16s%-12d%-6d%-6d%-8s%-10d" % (name, MTIME, 1000, 1000, mode, n)
            + fmag + pad(data, 2, b"\n"))


AR = b"!<arch>\n"


@seed("ar.valid__gnu-symbol-and-string-tables")
def _():
    n1, n2 = b"a_rather_long_object_name_1.o", b"another_long_object_name_2.o"
    table = n1 + b"/\n" + n2 + b"/\n"
    syms = struct.pack(">III", 2, 200, 300) + b"main\0helper\0"
    return (AR + ar_member(b"/", syms, mode=b"0") + ar_member(b"//", table)
            + ar_member(b"/0", b"object one")
            + ar_member(b"/%d" % (len(n1) + 2), b"object two!")
            + ar_member(b"short.o/", b"short object\n"))


@seed("ar.boundary__bsd-name-length-equals-size")
def _():
    return (AR + ar_member(b"__.SYMDEF", struct.pack("<II", 0, 0))
            + ar_member(b"sixteen-chars-nm", b"")
            + ar_member(b"#1/1", b"nD")
            + ar_member(b"#1/20", b"exactly-the-size.o\0\0")
            + ar_member(b"#1/21", b"one-more-than-size.o"))


@seed("ar.semantic__gnu-name-offset-outside-table")
def _():
    table = b"only_one_long_member_name.o/\n"
    return (AR + ar_member(b"//", table) + ar_member(b"/0", b"fine")
            + ar_member(b"/5", b"middle of a name")
            + ar_member(b"/%d" % (len(table) + 1), b"outside"))


@seed("ar.malformed__string-table-terminators-bad-fmag")
def _():
    return (AR + ar_member(b"plain.o/", b"plain")
            + ar_member(b"bad/mode", b"xy", mode=b"10z9")
            + ar_member(b"//", b"name_without_slash\nsl/ash/\n\nunterminated")
            + ar_member(b"/0", b"data") + ar_member(b"x.o/", b"data", fmag=b"'\n"))


@seed("ar.truncated__bsd-cut-inside-long-name")
def _():
    name = b"a-long-bsd-member-name-for-cutting.o"
    return (AR + ar_member(b"first.o", b"whole")
            + ar_member(b"#1/%d" % len(name), name + b"contents"))[:-24]


@seed("ar.oversized__bsd-name-and-size")
def _():
    return (AR + ar_member(b"ok.o", b"ok")
            + ar_member(b"#1/1000000", b"n" * 64, size=9999999999))


# --------------------------------------------------------------------------
# mtree
# --------------------------------------------------------------------------
@seed("mtree.valid__set-unset-relative-dirs-escapes")
def _():
    return (b"#mtree v2.0\n# comment\n\n"
            b"/set type=file uid=0 gid=0 mode=0644 nlink=1 flags=none\n"
            b".               type=dir mode=0755 time=1700000000.0\n"
            b"    file\\040one  size=12 time=1700000000.500000000 \\\n"
            b"                cksum=1234567 uname=user gname=user\n"
            b"    sub         type=dir mode=u=rwx,go=rx\n"
            b"        link    type=link link=../file\\040one mode=0777\n"
            b"        caf\\303\\251 size=3 optional\n"
            b"/unset uid flags\n"
            b"        tab\\tname\\#x size=1 nochange\n"
            b"    ..\n"
            b"    pipe        type=fifo\n"
            b"    sock        type=socket ignore\n"
            b"..\n"
            b"./sub/full-path size=9 inode=44 tags=a,b\n")


@seed("mtree.valid__path-last-form-digests-devices")
def _():
    d = b"0123456789abcdef"
    return (b"type=dir mode=0755 uid=0 gid=0 time=1700000000.0 ./dev\n"
            b"type=char mode=0666 device=native,1,3 uid=0 ./dev/null\n"
            b"type=block mode=0660 device=linux,8,1 gid=6 ./dev/sda1\n"
            b"type=char mode=0600 device=netbsd,4,64 ./dev/tty\n"
            b"type=char mode=0600 device=bsdos,4,6,1 ./dev/unit\n"
            b"type=char mode=0600 device=0x1234 resdevice=freebsd,0,9 ./dev/raw\n"
            b"type=file size=5 md5digest=" + d * 2 + b" rmd160digest=" + d * 2
            + d[:8] + b" sha1digest=" + d * 2 + d[:8] + b" ./bin/a\n"
            b"type=file size=6 sha256digest=" + d * 4 + b" sha384digest="
            + d * 6 + b" sha512digest=" + d * 8 + b" ./bin/b\n")


@seed("mtree.boundary__numeric-limits")
def _():
    return (b"#mtree\n"
            b"./zero type=file size=0 mode=0 uid=0 gid=0 time=0.0 nlink=0\n"
            b"./one type=file size=1 mode=1 time=1.1 nlink=1\n"
            b"./max-1 type=file size=9223372036854775806 mode=07776 "
            b"uid=4294967294 time=9223372036854775806.999999998\n"
            b"./max type=file size=9223372036854775807 mode=07777 "
            b"uid=9223372036854775807 time=9223372036854775807.999999999\n"
            b"./max+1 type=file size=9223372036854775808 mode=010000 "
            b"gid=9223372036854775808 time=9223372036854775808.1000000000\n"
            b"./min type=file time=-9223372036854775808.0 inode=-1\n"
            b"./dev type=char device=native,4294967295,4294967295\n"
            b"./" + b"n" * 255 + b" type=file size=0\n")


@seed("mtree.semantic__duplicate-paths-conflicting-types")
def _():
    return (b"#mtree\n"
            b"./a type=file size=10 mode=0644\n"
            b"./a type=dir size=20 mode=0755\n"
            b"./a uid=5 time=5.5\n"
            b"./b type=dir link=target size=4096 device=native,1,2\n"
            b"./c type=link size=3\n"
            b"./d type=file link=./a contents=./other md5=00ff sha256=ab\n"
            b"rel type=file size=1\n"
            b"..\n..\n..\n"
            b"rel type=dir\n"
            b"../escape type=file size=2\n")


@seed("mtree.malformed__bad-keywords-values-escapes")
def _():
    return (b"#mtree\n"
            b"./first type=file size=1\n"
            b"./type type=bogus mode=9z8 size=abc\n"
            b"./dev type=char device=martian,1,2\n"
            b"./dev2 type=char device=native,1\n"
            b"./dev3 type=block device=native,1,2,3,4,5\n"
            b"./novalue size= uid gid= time=. mode\n"
            b"./digest md5=xyz sha1=0g sha512=\n"
            b"./esc\\9\\77\\400\\q\\ unknownkey=1 =5 xattr\n"
            b"/set type= mode\n"
            b"./last type=file flags=,,\n"
            b"./cont type=file \\")


@seed("mtree.truncated__cut-in-continued-digest")
def _():
    full = (b"#mtree\n/set type=file uid=0 gid=0\n"
            b"./complete size=4 mode=0600\n"
            b"./partial size=100 mode=0644 \\\n    time=1700000000.25 \\\n"
            b"    sha256digest=" + b"0123456789abcdef" * 4 + b"\n")
    return full[:-30]


@seed("mtree.oversized__huge-sizes-long-keyword-lists")
def _():
    sets = b"/set type=file " + b" ".join(
        b"uid=%d" % i for i in range(120)) + b"\n"
    return (b"#mtree\n" + sets
            + b"./huge size=99999999999999999999999999 "
              b"nlink=99999999999999999999 mode=0777777777777777777777777\n"
            + b"./deep" + b"/d" * 600 + b" size=1152921504606846976\n"
            + b"./flags flags=" + b"uchg,nodump," * 60 + b"schg\n")


# --------------------------------------------------------------------------
# warc
# --------------------------------------------------------------------------
def warc(typ, body, uri=None, ver=b"1.0", date=b"2023-11-14T22:13:20Z",
         length=None, extra=()):
    n = b"%d" % len(body) if length is None else length
    lines = [b"WARC/" + ver, b"WARC-Type: " + typ]
    if uri is not None:
        lines.append(b"WARC-Target-URI: " + uri)
    if date is not None:
        lines.append(b"WARC-Date: " + date)
    lines.append(b"WARC-Record-ID: "
                 b"<urn:uuid:00000000-0000-4000-8000-000000000001>")
    lines += list(extra)
    lines.append(b"Content-Length: " + n)
    return b"\r\n".join(lines) + b"\r\n\r\n" + body + b"\r\n\r\n"


HTTP = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
        b"Last-Modified: Tue, 14 Nov 2023 22:13:20 GMT\r\n\r\n"
        b"<html>hello</html>\n")


@seed("warc.valid__all-record-types")
def _():
    u = b"http://example.com/dir/page.html"
    return (warc(b"warcinfo", b"software: seedgen\r\nformat: WARC 1.0\r\n",
                 extra=[b"Content-Type: application/warc-fields"])
            + warc(b"request", b"GET /dir/page.html HTTP/1.1\r\n\r\n", u)
            + warc(b"response", HTTP, u,
                   extra=[b"Content-Type: application/http;msgtype=response"])
            + warc(b"metadata", b"via: none\r\n", u)
            + warc(b"resource", b"plain resource\n", b"file:///srv/data.txt",
                   extra=[b"Last-Modified: 2020-02-29T23:59:59Z"])
            + warc(b"revisit", b"", u)
            + warc(b"conversion", b"converted", u)
            + warc(b"continuation", b"continued", u))


@seed("warc.valid__gzip-member-per-record-version-0-18")
def _():
    recs = [
        warc(b"warcinfo", b"software: old\r\n", ver=b"0.18"),
        warc(b"resource", b"ftp body\n", b"ftp://example.com/pub/readme",
             ver=b"0.18"),
        warc(b"response", HTTP, b"https://example.com/a/b?q=1", ver=b"0.18"),
        warc(b"resource", b"directory uri", b"http://example.com/dir/",
             ver=b"0.18"),
    ]
    return b"".join(gzip.compress(r, 9, mtime=0) for r in recs)


@seed("warc.boundary__content-length-0-1-version-and-date-limits")
def _():
    h = b"http://example.com"
    return (warc(b"resource", b"", h + b"/zero", ver=b"0.12",
                 date=b"1970-01-01T00:00:00Z")
            + warc(b"resource", b"1", h + b"/one", ver=b"0.17",
                   date=b"9999-12-31T23:59:59Z")
            + warc(b"resource", b"root", h + b"/")
            + warc(b"resource", b"host", h)
            + warc(b"resource", b"short", b"http://a/b",
                   date=b"2000-02-29T24:00:60Z")
            + warc(b"resource", b"long", h + b"/" + b"u" * 1024))


@seed("warc.semantic__duplicate-and-short-content-length")
def _():
    u = b"http://example.com/x"
    return (warc(b"resource", b"duplicate headers", u,
                 extra=[b"WARC-Type: request",
                        b"WARC-Target-URI: file:///other",
                        b"Last-Modified: 1901-01-01T00:00:00Z"])
            + warc(b"response", b"same uri again", u)
            + warc(b"resource", b"declared too short for the body", u + b"2",
                   length=b"9")
            + warc(b"resource", b"after", u + b"3"))


@seed("warc.malformed__bad-uri-type-and-missing-date")
def _():
    u = b"http://example.com/ok"
    return (warc(b"resource", b"good", u)
            + warc(b"nonsense", b"unknown type", u)
            + warc(b"resource", b"no scheme", b"not-a-uri")
            + warc(b"resource", b"blank in uri", b"http://example.com/a b\tc")
            + warc(b"resource", b"no uri")
            + warc(b"resource", b"bad date", u, date=b"2023-13-45 99:99")
            + warc(b"resource", b"no date", u, date=None))


@seed("warc.truncated__cut-in-response-body")
def _():
    return (warc(b"resource", b"complete\n", b"http://example.com/1")
            + warc(b"response", HTTP + prose(300),
                   b"http://example.com/2"))[:-200]


@seed("warc.oversized__content-length-int64-max")
def _():
    return (warc(b"resource", b"small", b"http://example.com/s")
            + warc(b"resource", prose(150), b"http://example.com/huge",
                   length=b"9223372036854775807"))


# --------------------------------------------------------------------------
# lha
# --------------------------------------------------------------------------
def crc16(data):
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0xA001 if crc & 1 else 0)
    return crc


def lzh_write_pt(bits, lens, nbits, special):
    if len(lens) <= 1:
        bits.put(0, nbits)
        bits.put(next(iter(lens), 0), nbits)
        return
    n = max(lens) + 1
    bits.put(n, nbits)
    i = 0
    while i < n:
        v = lens.get(i, 0)
        if v < 7:
            bits.put(v, 3)
        else:
            bits.put(7, 3)
            bits.put((1 << (v - 7)) - 1, v - 7)
            bits.put(0, 1)
        i += 1
        if i == special:
            skip = 0
            while skip < 3 and i < n and not lens.get(i, 0):
                skip += 1
                i += 1
            bits.put(skip, 2)


def lzh(data, wbits=13):
    """Encode data as one -lh5- (13), -lh6- (15) or -lh7- (16) block."""
    if not data:
        return b""
    syms = []
    for t in lz_tokens(data, (1 << wbits) - 1):
        if isinstance(t, int):
            syms.append((t, None, 0))
        else:
            d = t[1] - 1
            syms.append((256 + t[0] - 3, d.bit_length(), d))
    bits = Bits()
    bits.put(len(syms), 16)
    clens = code_lengths(tally(s[0] for s in syms), 16)
    plens = code_lengths(tally(s[1] for s in syms if s[1] is not None), 10)
    if len(clens) == 1:
        bits.put(0, 5)
        bits.put(0, 5)
        bits.put(0, 9)
        bits.put(next(iter(clens)), 9)
    else:
        n = max(clens) + 1
        ops = []
        i = 0
        while i < n:
            v = clens.get(i, 0)
            if v:
                ops.append((v + 2, 0, 0))
                i += 1
                continue
            run = 0
            while not clens.get(i + run, 0):
                run += 1
            i += run
            if run == 19:
                ops.append((0, 0, 0))
                run = 18
            if run <= 2:
                ops += [(0, 0, 0)] * run
            elif run <= 18:
                ops.append((1, run - 3, 4))
            else:
                ops.append((2, run - 20, 9))
        tlens = code_lengths(tally(o[0] for o in ops), 10)
        tcodes = canonical(tlens)
        lzh_write_pt(bits, tlens, 5, 3)
        bits.put(n, 9)
        for s, v, nb in ops:
            bits.put(*tcodes[s])
            bits.put(v, nb)
    lzh_write_pt(bits, plens, 4 if wbits == 13 else 5, -1)
    ccodes, pcodes = canonical(clens), canonical(plens)
    for c, p, d in syms:
        bits.put(*ccodes[c])
        if p is not None:
            bits.put(*pcodes[p])
            if p > 1:
                bits.put(d - (1 << (p - 1)), p - 1)
    return bits.take(8)


DOSTIME = ((2023 - 1980) << 25) | (11 << 21) | (14 << 16) | (22 << 11) | (13 << 5)


def lha_chain(exts, width):
    fmt = "<H" if width == 2 else "<I"
    sizes = [len(e) + width for e in exts] + [0]
    body = b"".join(e + struct.pack(fmt, sizes[i + 1])
                    for i, e in enumerate(exts))
    return struct.pack(fmt, sizes[0]), body


def lha0(name, method, comp, data, mode=0o100644, unix=True, crc=None,
         osize=None):
    rest = (method + struct.pack("<III", len(comp),
                                 len(data) if osize is None else osize, DOSTIME)
            + b"\x20\x00" + bytes([len(name)]) + name
            + struct.pack("<H", crc16(data) if crc is None else crc))
    if unix:
        rest += b"U\0" + struct.pack("<IHHH", MTIME, mode, 1000, 1000)
    return bytes([len(rest), sum(rest) & 0xFF]) + rest + comp


def lha1(name, method, comp, data, exts=()):
    first, body = lha_chain(list(exts), 2)
    rest = (method + struct.pack("<III", len(comp) + len(body), len(data),
                                 DOSTIME)
            + b"\x20\x01" + bytes([len(name)]) + name
            + struct.pack("<H", crc16(data)) + b"U" + first)
    return bytes([len(rest), sum(rest) & 0xFF]) + rest + body + comp


def lha23(level, method, comp, data, exts=(), hcrc=None, csize=None,
          osize=None, crc=None):
    width = 2 if level == 2 else 4
    first, body = lha_chain([b"\0\0\0"] + list(exts), width)
    fixed = 26 if level == 2 else 32
    total = fixed + len(body)
    tail = b""
    if level == 2 and total & 0xFF == 0:
        tail = b"\0"
        total += 1
    h = bytearray(
        struct.pack("<H", total if level == 2 else 4) + method
        + struct.pack("<III", len(comp) if csize is None else csize,
                      len(data) if osize is None else osize, MTIME)
        + bytes([0x20, level])
        + struct.pack("<H", crc16(data) if crc is None else crc) + b"U"
        + (b"" if level == 2 else struct.pack("<I", total))
        + first + body + tail)
    struct.pack_into("<H", h, fixed + 1, crc16(h) if hcrc is None else hcrc)
    return bytes(h) + comp


def x_name(n):
    return b"\x01" + n


def x_dir(n):
    return b"\x02" + n.replace(b"/", b"\xff")


def x_mode(m):
    return b"\x50" + struct.pack("<H", m)


X_OWNER = b"\x51" + struct.pack("<HH", 1000, 1000)


@seed("lha.valid__level-0-and-1-lh5-directory-symlink")
def _():
    text = prose(900)
    return (lha0(b"dos\\text.txt", b"-lh5-", lzh(text), text)
            + lha0(b"stored.txt", b"-lh0-", b"stored\n", b"stored\n",
                   unix=False)
            + lha0(b"larc.bin", b"-lz4-", b"larc stored", b"larc stored")
            + lha1(b"", b"-lhd-", b"", b"",
                   [x_dir(b"top/sub/"), x_mode(0o40755), X_OWNER])
            + lha1(b"", b"-lhd-", b"", b"",
                   [x_name(b"sym|text.txt"), x_dir(b"top/"), x_mode(0o120777)])
            + lha1(b"inner.txt", b"-lh5-", lzh(text[:300]), text[:300],
                   [x_dir(b"top/"), x_mode(0o100600),
                    b"\x54" + struct.pack("<I", MTIME)])
            + b"\0")


@seed("lha.valid__level-2-and-3-lh6-lh7-all-extensions")
def _():
    a, b = prose(1200, 7), prose(700, 8) + b"z" * 600
    ft = (MTIME + 11644473600) * 10000000
    ca = lzh(a, 15)
    return (lha23(2, b"-lh6-", ca, a, [
                x_name("caf\u00e9.txt".encode()), x_dir(b"dir/nested/"),
                b"\x46" + struct.pack("<I", 65001), b"\x3fcomment",
                b"\x40" + struct.pack("<H", 0x21),
                b"\x41" + struct.pack("<QQQ", ft, ft + 5, ft + 9),
                b"\x42" + struct.pack("<QQ", len(ca), len(a))])
            + lha23(3, b"-lh7-", lzh(b, 16), b, [
                x_name(b"level3.bin"), x_dir(b"dir/"), x_mode(0o100755),
                X_OWNER, b"\x52group", b"\x53user",
                b"\x54" + struct.pack("<I", MTIME)])
            + b"\0")


@seed("lha.boundary__header-size-255-256-tiny-lh5")
def _():
    run = b"a" * 257
    return (lha0(b"n" * 233, b"-lh5-", lzh(b"1"), b"1", unix=False)
            + lha23(2, b"-lh5-", lzh(run), run, [x_name(b"p" * 221)])
            + lha23(2, b"-lh5-", lzh(run + b"b"), run + b"b",
                    [x_name(b"q" * 222)])
            + lha23(2, b"-lh0-", b"", b"", [x_name(b"r" * 223)])
            + lha1(b"e", b"-lh5-", b"", b"", [b"\x01", b"\x02"])
            + b"\0")


@seed("lha.semantic__wrong-crc-and-original-size")
def _():
    t = prose(400)
    c = lzh(t)
    return (lha0(b"crc", b"-lh5-", c, t, crc=0x1234)
            + lha0(b"too-long", b"-lh5-", c, t, osize=1000)
            + lha0(b"too-short", b"-lh5-", c, t, osize=100)
            + lha23(2, b"-lhd-", b"body", b"body",
                    [x_name(b"dir-with-data"), x_mode(0o100644)])
            + lha23(2, b"-lh0-", b"abc", b"abc",
                    [x_name(b"header-crc")], hcrc=0xBEEF)
            + b"\0")


@seed("lha.malformed__oversubscribed-huffman-bad-extension")
def _():
    bits = Bits()
    bits.put(10, 16)
    bits.put(19, 5)
    for i in range(19):
        bits.put(1, 3)
        if i == 2:
            bits.put(0, 2)
    bits.put(0x155, 9)
    bad = bits.take(8) + noise(40)
    t = b"good data\n"
    ext = bytearray(lha23(2, b"-lh0-", t, t, [x_name(b"badext"),
                                             x_mode(0o100644)]))
    # Second extension size (after the 5-byte CRC extension) becomes 1.
    struct.pack_into("<H", ext, 29, 1)
    return (lha0(b"ok", b"-lh0-", t, t)
            + lha0(b"tree", b"-lh5-", bad, b"x" * 50)
            + lha0(b"method", b"-lh9-", t, t)
            + bytes(ext) + b"\0")


@seed("lha.truncated__level-1-lh7-cut-in-stream")
def _():
    t = prose(1500, 21)
    return (lha1(b"whole", b"-lh0-", b"whole", b"whole")
            + lha1(b"cut", b"-lh7-", lzh(t, 16), t,
                   [x_dir(b"d/"), x_mode(0o100644)]))[:-180]


@seed("lha.oversized__level-3-64-bit-size-extension")
def _():
    return (lha23(2, b"-lh0-", b"ok", b"ok", [x_name(b"ok")])
            + lha23(3, b"-lh0-", prose(100), b"", [
                x_name(b"huge"),
                b"\x42" + struct.pack("<QQ", 1 << 40, 1 << 40)],
                csize=0xFFFFFFFF, osize=0xFFFFFFFF))


# --------------------------------------------------------------------------
# cab
# --------------------------------------------------------------------------
LZX_SLOTS = {15: 30, 16: 32, 17: 34, 18: 36, 19: 38, 20: 42, 21: 50}
LZX_EXTRA = [0 if s < 4 else min(17, s // 2 - 1) for s in range(50)]
LZX_BASE = [sum(1 << e for e in LZX_EXTRA[:s]) for s in range(50)]


def lzx_write_lens(bits, prev, new, lo, hi):
    ops = []
    i = lo
    while i < hi:
        v = new[i]
        run = 1
        while i + run < hi and new[i + run] == v:
            run += 1
        delta = (prev[i] - v) % 17
        if v == 0 and run >= 20:
            run = min(run, 51)
            ops.append((18, run - 20, 5))
        elif v == 0 and run >= 4:
            run = min(run, 19)
            ops.append((17, run - 4, 4))
        elif run >= 4:
            run = min(run, 5)
            ops += [(19, run - 4, 1), (delta, 0, 0)]
        else:
            run = 1
            ops.append((delta, 0, 0))
        i += run
    lens = code_lengths(tally(o[0] for o in ops), 10, fill=True)
    codes = canonical(lens)
    for s in range(20):
        bits.put(lens.get(s, 0), 4)
    for s, v, nb in ops:
        bits.put(*codes[s])
        bits.put(v, nb)


def lzx(data, wbits, plan, e8=0):
    """Encode one frame (at most 32 KiB). plan: [(block type, byte count)]."""
    out = bytearray()
    bits = Bits()

    def flush():
        raw = bits.take(16)
        for k in range(0, len(raw), 2):
            out.extend((raw[k + 1], raw[k]))

    bits.put(1 if e8 else 0, 1)
    if e8:
        bits.put(e8, 32)
    nmain = 256 + 8 * LZX_SLOTS.get(wbits, 50)
    main_prev, len_prev = [0] * nmain, [0] * 249
    rep = [1, 1, 1]
    pos = 0
    for kind, size in plan:
        bits.put(kind, 3)
        bits.put(size, 24)
        end = pos + size
        if kind == 3:
            bits.put(0, 16 - bits.count % 16)
            flush()
            out += struct.pack("<III", *rep) + pad(data[pos:end], 2)
            pos = end
            continue
        items = []
        for t in lz_tokens(data, (1 << wbits) - 3, pos, end):
            if isinstance(t, int):
                items.append((t, None, 0, 0))
                continue
            length, dist = t
            rest = 0
            if dist in rep:
                slot = rep.index(dist)
                rep[0], rep[slot] = rep[slot], rep[0]
            else:
                rep = [dist, rep[0], rep[1]]
                slot = max(s for s in range(50) if LZX_BASE[s] <= dist + 2)
                rest = dist + 2 - LZX_BASE[slot]
            head = min(length - 2, 7)
            items.append((256 + slot * 8 + head,
                          length - 9 if head == 7 else None,
                          LZX_EXTRA[slot], rest))
        acodes = {}
        if kind == 2:
            freq = dict.fromkeys(range(8), 1)
            for _, _, extra, rest in items:
                if extra >= 3:
                    freq[rest & 7] += 1
            alens = code_lengths(freq, 7)
            acodes = canonical(alens)
            for s in range(8):
                bits.put(alens[s], 3)
        mlens = code_lengths(tally(i[0] for i in items), 16, fill=True)
        llens = code_lengths(tally(i[1] for i in items if i[1] is not None),
                             16, fill=True)
        main_new = [mlens.get(s, 0) for s in range(nmain)]
        len_new = [llens.get(s, 0) for s in range(249)]
        lzx_write_lens(bits, main_prev, main_new, 0, 256)
        lzx_write_lens(bits, main_prev, main_new, 256, nmain)
        lzx_write_lens(bits, len_prev, len_new, 0, 249)
        main_prev, len_prev = main_new, len_new
        mcodes, lcodes = canonical(mlens), canonical(llens)
        for sym, foot, extra, rest in items:
            bits.put(*mcodes[sym])
            if foot is not None:
                bits.put(*lcodes[foot])
            if kind == 2 and extra >= 3:
                bits.put(rest >> 3, extra - 3)
                bits.put(*acodes[rest & 7])
            else:
                bits.put(rest, extra)
        pos = end
    flush()
    return bytes(out)


def cab_sum(data):
    n = len(data) // 4 * 4
    x = int.from_bytes(data[n:], "big")
    for (w,) in struct.iter_unpack("<I", data[:n]):
        x ^= w
    return x


def cab_data(payload, usize, reserve=b"", csum=None):
    head = struct.pack("<HH", len(payload), usize) + reserve
    if csum is None:
        csum = cab_sum(payload) ^ cab_sum(head)
    return struct.pack("<I", csum) + head + payload


def mszip(data):
    blocks = []
    prev = b""
    for i in range(0, len(data), 32768):
        chunk = data[i:i + 32768]
        if prev:
            co = zlib.compressobj(9, zlib.DEFLATED, -15, 9, zdict=prev)
        else:
            co = zlib.compressobj(9, zlib.DEFLATED, -15, 9)
        blocks.append(cab_data(b"CK" + co.compress(chunk) + co.flush(),
                               len(chunk)))
        prev = chunk
    return blocks


def cab(folders, files, flags=0, reserve=None, strings=b""):
    """folders: (type, blocks[, count]); files: (name, size, off, folder, attr);
    reserve: (header bytes, per-folder bytes, per-data length)."""
    extra = b""
    fres = b""
    if reserve:
        flags |= 4
        fres = reserve[1]
        extra = (struct.pack("<HBB", len(reserve[0]), len(fres), reserve[2])
                 + reserve[0])
    extra += strings
    date = ((2023 - 1980) << 9) | (11 << 5) | 14
    time = (22 << 11) | (13 << 5) | 10
    cffiles = b"".join(
        struct.pack("<IIHHHH", size, off, folder, date, time, attr)
        + name + b"\0" for name, size, off, folder, attr in files)
    files_off = 36 + len(extra) + len(folders) * (8 + len(fres))
    data_off = files_off + len(cffiles)
    cffolders = b""
    body = b""
    for f in folders:
        count = f[2] if len(f) > 2 else len(f[1])
        cffolders += struct.pack("<IHH", data_off + len(body), count, f[0])
        cffolders += fres
        body += b"".join(f[1])
    head = b"MSCF" + struct.pack(
        "<IIIIIBBHHHHH", 0, data_off + len(body), 0, files_off, 0, 3, 1,
        len(folders), len(files), flags, 0x1234, 0)
    return head + extra + cffolders + cffiles + body


@seed("cab.valid__stored-two-folders-reserve-utf8")
def _():
    a, b = prose(300), b"second folder data\n"
    res = b"RSV!"
    return cab(
        [(0, [cab_data(a[:200], 200, res), cab_data(a[200:], 100, res)]),
         (0, [cab_data(b, len(b), res)])],
        [(b"dir\\first.txt", 150, 0, 0, 0x20),
         (b"dir\\spans-blocks.txt", 150, 150, 0, 0x21),
         ("caf\u00e9\\\u65e5.txt".encode(), len(b), 0, 1, 0xA0)],
        reserve=(b"header-reserve", b"fold", 4))


@seed("cab.valid__mszip-cross-block-dictionary")
def _():
    unit = prose(1000, 5)
    data = (unit * 40)[:36000]
    return cab([(1, mszip(data))],
               [(b"big.txt", 33000, 0, 0, 0x20),
                (b"tail.exe", 3000, 33000, 0, 0x60)])


@seed("cab.valid__lzx-verbatim-aligned-e8-translation")
def _():
    code = b"".join(b"\x55\x8b\xec\xe8" + struct.pack("<i", 4000 - i * 40)
                    + b"\x5d\xc3" for i in range(30))
    data = code + prose(2400, 3) + b"\0" * 400 + prose(500, 3)
    half = len(data) // 2
    frame = lzx(data, 15, [(1, half), (2, len(data) - half)], e8=12000000)
    return cab([(0x0F03, [cab_data(frame, len(data))])],
               [(b"code.dll", len(code), 0, 0, 0x20),
                (b"text.txt", len(data) - len(code), len(code), 0, 0x20)])


@seed("cab.valid__lzx-uncompressed-block-window-21")
def _():
    raw = noise(301)
    rows = b"".join(b"row %02d|" % (i % 7) + raw[i:i + 5] for i in range(120))
    data = raw + rows + raw
    frame = lzx(data, 21, [(3, len(raw)), (2, len(rows)), (1, len(raw))])
    return cab([(0x1503, [cab_data(frame, len(data))])],
               [(b"raw.bin", len(raw), 0, 0, 0x20),
                (b"rows.bin", len(rows) + len(raw), len(raw), 0, 0x20)])


@seed("cab.boundary__mszip-block-32768-plus-one-empty-files")
def _():
    data = b"\0" * 32767 + b"XY"
    return cab([(1, mszip(data))],
               [(b"empty-start", 0, 0, 0, 0x20),
                (b"max-minus-one", 32767, 0, 0, 0x20),
                (b"one-at-edge", 1, 32767, 0, 0x20),
                (b"one-in-next", 1, 32768, 0, 0x20),
                (b"empty-end", 0, 32769, 0, 0x20),
                (b"n" * 255, 0, 32769, 0, 0x20)])


@seed("cab.boundary__lzx-window-15-21-22")
def _():
    folders, files = [], []
    for i, w in enumerate((15, 21, 22)):
        t = prose(260, 30 + i) + b"m" * 257
        folders.append(((w << 8) | 3,
                        [cab_data(lzx(t, w, [(1, len(t))]), len(t))]))
        files.append((b"window-%d" % w, len(t), 0, i, 0x20))
    return cab(folders, files)


@seed("cab.semantic__continued-folder-bad-checksum-wrong-length")
def _():
    a = prose(200)
    return cab(
        [(0, [cab_data(a, 200, csum=0xDEADBEEF)]),
         (0, [cab_data(a, 200)])],
        [(b"continued.txt", 100, 0, 0xFFFD, 0x20),
         (b"overlap.txt", 150, 50, 0, 0x20),
         (b"longer-than-folder.txt", 500, 100, 1, 0x20)],
        flags=1, strings=b"previous.cab\0Disk 1\0")


@seed("cab.malformed__mszip-signature-and-quantum-type")
def _():
    t = prose(250)
    good = mszip(t)
    co = zlib.compressobj(9, zlib.DEFLATED, -15)
    payload = b"KC" + co.compress(t) + co.flush()
    return cab(
        [(1, good), (1, [cab_data(payload, len(t))]),
         (0x1472, [cab_data(noise(60), 100)]),
         (0x000F, [cab_data(b"unknown", 7)])],
        [(b"good.txt", len(t), 0, 0, 0x20),
         (b"bad-signature.txt", len(t), 0, 1, 0x20),
         (b"quantum.txt", 100, 0, 2, 0x20),
         (b"unknown.txt", 7, 0, 3, 0x20)])


@seed("cab.truncated__lzx-aligned-cut-in-cfdata")
def _():
    t = prose(3000, 17)
    frame = lzx(t, 17, [(2, len(t))])
    whole = cab([(0, [cab_data(b"complete", 8)]),
                 (0x1103, [cab_data(frame, len(t))])],
                [(b"complete.txt", 8, 0, 0, 0x20),
                 (b"cut.txt", len(t), 0, 1, 0x20)])
    return whole[:-(len(frame) // 3)]


@seed("cab.oversized__two-gigabyte-file-65535-blocks")
def _():
    t = prose(300, 41)
    return cab([(0, [cab_data(b"ok", 2)]), (1, mszip(t), 65535)],
               [(b"ok.txt", 2, 0, 0, 0x20),
                (b"huge.bin", 0x7FFF0000, 0, 1, 0x20)])


# --------------------------------------------------------------------------
def main():
    if len(sys.argv) != 2:
        sys.exit("usage: gen.py <output-directory>")
    failed = 0
    for name, build in SEEDS:
        try:
            data = build()
            if len(data) >= 65536:
                raise ValueError("seed is too large: %d bytes" % len(data))
            with open(os.path.join(sys.argv[1], name), "wb") as f:
                f.write(data)
        except Exception as exc:
            failed += 1
            print("%s: %s: %s" % (name, type(exc).__name__, exc),
                  file=sys.stderr)
    print("wrote %d of %d seeds" % (len(SEEDS) - failed, len(SEEDS)))


if __name__ == "__main__":
    main()
```