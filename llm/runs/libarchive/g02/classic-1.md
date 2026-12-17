```python
#!/usr/bin/env python3
"""Generate deterministic libarchive fuzzing seeds into the directory sys.argv[1]."""
import binascii
import gzip
import heapq
import lzma
import os
import struct
import sys
import zlib

MTIME = 1715941230
SEEDS = []


def seed(name):
    def register(func):
        SEEDS.append((name, func))
        return func
    return register


def text(size, tag=b"seed"):
    out = bytearray()
    i = 0
    while len(out) < size:
        out += b"%s line %d: the quick brown fox %d\n" % (tag, i, i * i % 97)
        i += 1
    return bytes(out[:size])


def pad(data, n, fill=b"\0"):
    return data + fill * (-len(data) % n)


def gz(data):
    return gzip.compress(data, 9, mtime=0)


# ---------------------------------------------------------------- entropy coding

def huffman_lengths(freqs, limit):
    lengths = [0] * len(freqs)
    weights = {i: f for i, f in enumerate(freqs) if f}
    if not weights:
        return lengths
    if len(weights) == 1:
        lengths[next(iter(weights))] = 1
        return lengths
    while True:
        heap = [(w, i, (i,)) for i, w in weights.items()]
        heapq.heapify(heap)
        depth = dict.fromkeys(weights, 0)
        tick = len(freqs)
        while len(heap) > 1:
            a = heapq.heappop(heap)
            b = heapq.heappop(heap)
            for s in a[2] + b[2]:
                depth[s] += 1
            heapq.heappush(heap, (a[0] + b[0], tick, a[2] + b[2]))
            tick += 1
        if max(depth.values()) <= limit:
            for s, d in depth.items():
                lengths[s] = d
            return lengths
        weights = {i: (w + 1) // 2 for i, w in weights.items()}


def canonical(lengths):
    codes = {}
    code = 0
    for n in range(1, 17):
        for s, l in enumerate(lengths):
            if l == n:
                codes[s] = (code, n)
                code += 1
        code <<= 1
    return codes


def lz77(data, start, end, max_len, max_dist):
    last = {}
    for i in range(start):
        last[data[i:i + 3]] = i
    out = []
    i = start
    while i < end:
        j = last.get(data[i:i + 3], -1)
        n = 0
        if j >= 0 and i - j <= max_dist and i + 3 <= end:
            n = 3
            while n < max_len and i + n < end and data[j + n] == data[i + n]:
                n += 1
        if n:
            out.append((n, i - j))
        else:
            out.append(data[i])
            n = 1
        for k in range(i, i + n):
            last[data[k:k + 3]] = k
        i += n
    return out


# ---------------------------------------------------------------- tar

def tar_num(value, width):
    if isinstance(value, bytes):
        return value[:width].ljust(width, b"\0")
    if 0 <= value < 8 ** (width - 1):
        return b"%0*o\0" % (width - 1, value)
    raw = bytearray((value & ((1 << (8 * width)) - 1)).to_bytes(width, "big"))
    raw[0] |= 0x80
    return bytes(raw)


def tar_header(name, size=0, kind=b"0", mode=0o644, uid=1000, gid=1000,
               mtime=MTIME, link=b"", fmt="ustar", dev=(0, 0), prefix=b"",
               tail=None, bad_sum=False):
    h = bytearray(512)

    def put(off, value):
        h[off:off + len(value)] = value

    put(0, name[:100])
    put(100, tar_num(mode, 8))
    put(108, tar_num(uid, 8))
    put(116, tar_num(gid, 8))
    put(124, tar_num(size, 12))
    put(136, tar_num(mtime, 12))
    put(156, kind)
    put(157, link[:100])
    if fmt != "v7":
        put(257, b"ustar  \0" if fmt == "gnu" else b"ustar\x0000")
        put(265, b"user")
        put(297, b"group")
        put(329, tar_num(dev[0], 8))
        put(337, tar_num(dev[1], 8))
        put(345, tail if tail is not None else prefix[:155])
    h[148:156] = b" " * 8
    total = sum(h) + (77 if bad_sum else 0)
    h[148:156] = b"%06o\0 " % total
    return bytes(h)


def tar_member(name, data=b"", **kw):
    kw.setdefault("size", len(data))
    return tar_header(name, **kw) + pad(data, 512)


def pax_record(key, value):
    body = b" " + key + b"=" + value + b"\n"
    n = len(body)
    while len(b"%d" % n) + len(body) != n:
        n = len(b"%d" % n) + len(body)
    return b"%d" % n + body


def pax(records, kind=b"x"):
    body = b"".join(pax_record(k, v) for k, v in records)
    return tar_member(b"PaxHeaders/entry", body, kind=kind)


def sparse_slots(extents):
    return b"".join(tar_num(o, 12) + tar_num(n, 12) for o, n in extents)


def gnu_tail(extents, extended, realsize):
    return (tar_num(MTIME, 12) + tar_num(MTIME, 12) + bytes(12) + bytes(5)
            + sparse_slots(extents).ljust(96, b"\0")
            + (b"\1" if extended else b"\0") + tar_num(realsize, 12))


def sparse_ext(extents, more):
    return (sparse_slots(extents).ljust(504, b"\0")
            + (b"\1" if more else b"\0")).ljust(512, b"\0")


TAR_END = bytes(1024)


@seed("tar.valid__gnu-longname-longlink-oldsparse")
def _():
    long_name = b"deep/" * 30 + b"file.txt"
    long_link = b"target/" * 25 + b"end"
    out = tar_header(b"volume-1", kind=b"V", fmt="gnu")
    out += tar_member(b"././@LongLink", long_name + b"\0", kind=b"L", fmt="gnu")
    out += tar_member(long_name, b"long name body\n", fmt="gnu")
    out += tar_member(b"././@LongLink", long_link + b"\0", kind=b"K", fmt="gnu")
    out += tar_header(b"symlink", kind=b"2", link=long_link, fmt="gnu")
    ext = [(i * 4096, 512) for i in range(6)] + [(32768, 0)]
    out += tar_header(b"sparse.bin", size=6 * 512, kind=b"S", fmt="gnu",
                      tail=gnu_tail(ext[:4], True, 32768))
    out += sparse_ext(ext[4:], False) + text(6 * 512)
    return out + TAR_END


@seed("tar.valid__pax-sparse10-xattr-acl")
def _():
    out = pax([(b"comment", b"global header"), (b"gname", b"staff")], b"g")
    out += pax([
        (b"hdrcharset", b"ISO-IR 10646 2000 UTF-8"),
        (b"path", "d\u00e9p\u00f4t/\u65e5\u672c.txt".encode()),
        (b"mtime", b"1715941230.123456789"), (b"atime", b"1715941231.5"),
        (b"ctime", b"1715941232.25"),
        (b"LIBARCHIVE.creationtime", b"1600000000.75"),
        (b"uid", b"3000000"), (b"gid", b"3000001"), (b"uname", b"user"),
        (b"SCHILY.dev", b"2049"), (b"SCHILY.ino", b"123456"),
        (b"SCHILY.nlink", b"1"), (b"SCHILY.fflags", b"nodump,uappnd"),
        (b"SCHILY.acl.access",
         b"user::rw-,user:user:r--:1000,group::r--,mask::r--,other::r--"),
        (b"SCHILY.acl.default", b"user::rwx,group::r-x,other::---"),
        (b"SCHILY.xattr.user.raw", b"\x00\x01binary"),
        (b"LIBARCHIVE.xattr.user.a%20b", b"aGVsbG8gd29ybGQ"),
        (b"RHT.security.selinux", b"system_u:object_r:etc_t:s0"),
    ])
    out += tar_member(b"fallback.txt", b"pax attributes\n")
    sparse_map = pad(b"3\n0\n512\n8192\n512\n20480\n0\n", 512)
    out += pax([(b"GNU.sparse.major", b"1"), (b"GNU.sparse.minor", b"0"),
                (b"GNU.sparse.name", b"sparse10.bin"),
                (b"GNU.sparse.realsize", b"20480")])
    out += tar_member(b"GNUSparseFile.0/sparse10.bin", sparse_map + text(1024))
    return out + TAR_END


@seed("tar.valid__ustar-types-macext-concatenated")
def _():
    finder = b"TEXTttxt".ljust(32, b"\0")
    double = (struct.pack(">II16sH", 0x00051607, 0x00020000, b"Mac OS X", 1)
              + struct.pack(">III", 9, 38, 32) + finder)
    out = tar_header(b"dir/", kind=b"5", mode=0o755)
    out += tar_member(b"dir/._doc", double)
    out += tar_member(b"dir/doc", b"resource fork owner\n")
    out += tar_header(b"dir/hard", kind=b"1", link=b"dir/doc")
    out += tar_header(b"dir/soft", kind=b"2", link=b"doc")
    out += tar_header(b"dev/char", kind=b"3", dev=(5, 1))
    out += tar_header(b"dev/block", kind=b"4", dev=(8, 17))
    out += tar_header(b"fifo", kind=b"6")
    out += tar_member(b"contiguous", b"type seven\n", kind=b"7")
    out += TAR_END
    out += tar_member(b"leaf", b"second archive\n", prefix=b"some/prefix")
    return out + TAR_END


@seed("tar.valid__v7-solaris-acl-holes-uu-xz")
def _():
    tar = tar_header(b"old/", kind=b"\0", mode=0o755, fmt="v7")
    tar += tar_member(b"old/v7.txt", b"seventh edition\n", kind=b"\0", fmt="v7")
    acl = b"1000004\0user::rw-,group::r--,mask:r--,other:r--\0"
    tar += tar_member(b"acl", acl, kind=b"A")
    tar += tar_member(b"with-acl", b"solaris acl\n")
    tar += pax([(b"SUN.holesdata", b" 0 512 1024 1536"),
                (b"SCHILY.realsize", b"1536")], b"X")
    tar += tar_member(b"holes.bin", text(1024))
    xz = lzma.compress(tar + TAR_END, format=lzma.FORMAT_XZ,
                       check=lzma.CHECK_CRC32)
    out = b"begin 644 archive.tar.xz\n"
    for i in range(0, len(xz), 45):
        out += binascii.b2a_uu(xz[i:i + 45], backtick=True)
    return out + b"`\nend\n"


@seed("tar.boundary__full-name-fields-block-sizes")
def _():
    out = b""
    for size, nlen, plen in ((0, 99, 154), (1, 100, 155), (511, 100, 0),
                             (512, 1, 155), (513, 1, 1)):
        out += tar_member(b"n" * nlen, text(size), prefix=b"p" * plen)
    out += tar_member(b"././@LongLink", b"g" * 101, kind=b"L", fmt="gnu")
    out += tar_member(b"g" * 100, b"x", fmt="gnu")
    return out + TAR_END


@seed("tar.boundary__int64-limits-sparse01-map")
def _():
    top = (1 << 63) - 1
    out = b""
    for i, v in enumerate((top - 1, top, top + 1, -1, -top - 1)):
        out += tar_header(b"mtime%d" % i, mtime=v, uid=0o7777777 + i % 2,
                          fmt="gnu")
    out += pax([(b"mtime", b"9223372036854775807.999999999"),
                (b"atime", b"-9223372036854775808"),
                (b"uid", b"9223372036854775808")])
    out += tar_header(b"pax-limits")
    out += pax([(b"GNU.sparse.size", b"9223372036854775807"),
                (b"GNU.sparse.numblocks", b"3"),
                (b"GNU.sparse.name", b"sparse01"),
                (b"GNU.sparse.map", b"0,1,1,0,9223372036854775806,1")])
    out += tar_member(b"GNUSparseFile.1/sparse01", b"AB")
    out += tar_header(b"max-size", size=top, fmt="gnu") + text(512)
    return out


@seed("tar.semantic__contradictory-size-links-sparse00")
def _():
    out = tar_member(b"hard-with-body", text(600), kind=b"1", link=b"other")
    out += tar_header(b"dir-with-size/", size=512, kind=b"5")
    out += tar_member(b"after-dir", b"after\n")
    out += pax([(b"size", b"5"), (b"size", b"700"), (b"path", b"first"),
                (b"path", b"second")])
    out += tar_header(b"header-says-3", size=3) + pad(text(700), 512)
    out += pax([(b"GNU.sparse.size", b"100"), (b"GNU.sparse.numblocks", b"9"),
                (b"GNU.sparse.offset", b"4096"), (b"GNU.sparse.numbytes", b"300"),
                (b"GNU.sparse.offset", b"0"), (b"GNU.sparse.numbytes", b"300")])
    out += tar_member(b"overlapping-sparse", text(512))
    out += tar_member(b"bad-checksum", b"sum is wrong\n", bad_sum=True)
    return out + TAR_END


@seed("tar.malformed__illegal-octal-and-pax-records")
def _():
    out = tar_member(b"good", b"good\n")
    out += tar_header(b"bad-numbers", mode=b"rw-r--r", uid=b"  9 8 7",
                      mtime=b"-12x4567890", dev=(b"zz", b"\xff\xff"))
    out += tar_header(b"odd-type", kind=b"~")
    records = (pax_record(b"LIBARCHIVE.xattr.user.k", b"!!not*base64==")
               + pax_record(b"SCHILY.acl.access", b"user:::::rwz,,bogus")
               + pax_record(b"GNU.sparse.map", b"0,12,x,4,")
               + b"12 novalue!\n" + b"25 path=short\n" + b"zz mtime=1\n")
    out += tar_member(b"PaxHeaders/bad", records, kind=b"x")
    out += tar_member(b"after-bad-pax", b"body\n")
    return out + TAR_END


@seed("tar.truncated__second-sparse-extension")
def _():
    ext = [(i * 1024, 512) for i in range(40)]
    out = tar_member(b"first", b"complete\n", fmt="gnu")
    out += tar_header(b"sparse", size=40 * 512, kind=b"S", fmt="gnu",
                      tail=gnu_tail(ext[:4], True, 40960))
    out += sparse_ext(ext[4:25], True) + sparse_ext(ext[25:], False)
    return out[:-300]


@seed("tar.oversized__sparse10-map-count-and-size")
def _():
    out = pax([(b"GNU.sparse.major", b"1"), (b"GNU.sparse.minor", b"0"),
               (b"GNU.sparse.name", b"huge"),
               (b"GNU.sparse.realsize", b"4611686018427387904")])
    body = b"9999\n" + b"".join(b"%d\n4096\n" % (i << 40) for i in range(40))
    return out + tar_header(b"huge", size=1 << 40, fmt="gnu") + pad(body, 512)


# ---------------------------------------------------------------- cpio

def newc(name, data=b"", mode=0o100644, ino=1, nlink=1, magic=b"070701",
         check=0, rdev=(0, 0), filesize=None, namesize=None):
    name += b"\0"
    fields = (ino, mode, 1000, 1000, nlink, MTIME,
              len(data) if filesize is None else filesize, 8, 1, rdev[0],
              rdev[1], len(name) if namesize is None else namesize, check)
    head = magic + b"".join(b"%08x" % f for f in fields)
    return pad(head + name, 4) + pad(data, 4)


def odc(name, data=b"", mode=0o100644, ino=1, nlink=1, rdev=0):
    name += b"\0"
    return (b"070707%06o%06o%06o%06o%06o%06o%06o%011o%06o%011o"
            % (2049, ino, mode, 1000, 1000, nlink, rdev, MTIME, len(name),
               len(data)) + name + data)


def afio(name, data=b"", mode=0o100644, ino=1):
    name += b"\0"
    return (b"070727%08x%016xm%06o%08x%08x%08x%08x%016xn%04x%04x%04xs%016x:"
            % (2049, ino, mode, 100000, 100000, 1, 0, MTIME, len(name), 0, 0,
               len(data)) + name + data)


def cpio_bin(name, data=b"", mode=0o100644, ino=1, nlink=1, order="<",
             mtime=MTIME, nul=True):
    if nul:
        name += b"\0"
    size = len(data)
    return (struct.pack(order + "13H", 0o070707, 2049, ino, mode, 1000, 1000,
                        nlink, 0, mtime >> 16, mtime & 0xFFFF, len(name),
                        size >> 16, size & 0xFFFF)
            + pad(name, 2) + pad(data, 2))


TRAILER = b"TRAILER!!!"


def rpm_header(entries, store):
    return (b"\x8e\xad\xe8\x01" + bytes(4)
            + struct.pack(">II", len(entries), len(store))
            + b"".join(struct.pack(">IIII", *e) for e in entries) + store)


@seed("cpio.valid__rpm-gzip-newc-crc-hardlinks")
def _():
    data = b"shared body\n"
    body = newc(b"usr", mode=0o040755, ino=2, nlink=2)
    body += newc(b"usr/a", ino=3, nlink=2)
    body += newc(b"usr/b", data, ino=3, nlink=2)
    body += newc(b"usr/link", b"a", mode=0o120777, ino=4)
    body += newc(b"usr/null", mode=0o020666, ino=5, rdev=(1, 3))
    body += newc(b"usr/crc", data, ino=6, magic=b"070702", check=sum(data))
    body += newc(TRAILER, mode=0, ino=0)
    lead = struct.pack(">4sBBHH66sHH16s", b"\xed\xab\xee\xdb", 3, 0, 0, 1,
                       b"seed-1.0-1", 1, 5, b"")
    sig = rpm_header([(1000, 4, 0, 1)], struct.pack(">I", 1234))
    main = rpm_header([(1000, 6, 0, 1), (1001, 6, 5, 1)], b"seed\x001.0\0")
    return lead + pad(sig, 8) + main + gz(pad(body, 512))


@seed("cpio.valid__odc-and-afio-large")
def _():
    out = odc(b"dir", mode=0o040755, ino=1, nlink=2)
    out += odc(b"dir/file", b"portable ascii\n", ino=2)
    out += odc(b"dir/link", b"file", mode=0o120777, ino=3)
    out += odc(b"dir/tty", mode=0o020620, ino=4, rdev=0o2401)
    out += afio(b"dir/large-inode", b"afio extended header\n", ino=1 << 40)
    out += odc(TRAILER, mode=0, ino=0)
    return pad(out, 512)


@seed("cpio.boundary__binary-le-name-and-size-limits")
def _():
    out = cpio_bin(b"even1", b"", ino=0)
    out += cpio_bin(b"odd1", b"x", ino=0xFFFF, mtime=0x7FFFFFFF)
    out += cpio_bin(b"n", b"xy", ino=0xFFFE, mtime=0x80000000)
    out += cpio_bin(b"", b"empty name", ino=3, mtime=0xFFFFFFFF)
    out += cpio_bin(b"", b"zero name size", ino=4, mtime=0, nul=False)
    out += cpio_bin(b"p" * 1023, b"abc", ino=5, nlink=0xFFFF)
    return out + cpio_bin(TRAILER, mode=0, ino=0)


@seed("cpio.semantic__crc-mismatch-link-conflicts")
def _():
    out = newc(b"crc-wrong", b"checksum differs\n", magic=b"070702", check=1)
    out += newc(b"link1", b"first body", ino=7, nlink=3)
    out += newc(b"link2", b"another, longer body", ino=7, nlink=3)
    out += newc(b"link3", mode=0o040755, ino=7, nlink=1)
    out += newc(b"empty-symlink", mode=0o120777, ino=8)
    out += newc(b"dir-with-data", b"directory bytes", mode=0o040755, ino=9)
    out += newc(b"short\0hidden", b"embedded nul", ino=10)
    return out + newc(TRAILER, b"trailer data", mode=0, ino=0)


@seed("cpio.malformed__newc-junk-resync-bad-hex")
def _():
    out = newc(b"before", b"good entry\n")
    out += b"junk 07070 0707 070701zz" + b"\x55" * 41
    out += newc(b"resynced", b"found again\n", ino=2)
    bad = bytearray(newc(b"bad-hex", b"data", ino=3))
    bad[54:62] = b"0000 -0G"
    return out + bytes(bad) + newc(b"later", b"tail", ino=4) + newc(TRAILER)


@seed("cpio.truncated__binary-be-symlink-target")
def _():
    out = cpio_bin(b"file", b"big endian\n", order=">")
    out += cpio_bin(b"link", b"a/rather/long/symlink/target", mode=0o120777,
                    ino=2, order=">")
    return out[:-13]


@seed("cpio.oversized__newc-symlink-one-mib")
def _():
    out = newc(b"ok", b"fine\n")
    return out + newc(b"link", b"short target", mode=0o120777, ino=2,
                      filesize=0x100000)


# ---------------------------------------------------------------- ar

def ar_member(name, data=b"", size=None, mode=b"100644", end=b"`\n"):
    head = (name.ljust(16) + (b"%d" % MTIME).ljust(12) + b"1000".ljust(6)
            + b"1000".ljust(6) + mode.ljust(8)
            + (b"%d" % (len(data) if size is None else size)).ljust(10) + end)
    return head + pad(data, 2, b"\n")


AR = b"!<arch>\n"


@seed("ar.valid__gnu-symtab-string-table")
def _():
    names = b"a_very_long_member_name.o/\nanother_long_member_name.o/\n"
    table = ar_member(b"//", names)
    symbols = b"main\0helper\0"
    first = len(AR) + 60 + len(pad(bytes(12) + symbols, 2)) + len(table)
    body1 = b"\x7fELF object one"
    symtab = struct.pack(">III", 2, first, first + 60 + len(pad(body1, 2)))
    out = AR + ar_member(b"/", symtab + symbols) + table
    out += ar_member(b"/0", body1)
    out += ar_member(b"/%d" % (names.index(b"\n") + 1), b"object two")
    return out + ar_member(b"short.o/", b"odd")


@seed("ar.boundary__bsd-name-fills-member")
def _():
    out = AR + ar_member(b"__.SYMDEF", struct.pack("<II", 0, 0))
    out += ar_member(b"#1/12", b"only-name.o\0")
    out += ar_member(b"#1/1", b"nX")
    out += ar_member(b"#1/20", b"name with spaces.o\0\0" + b"payload")
    out += ar_member(b"sixteen-chars-nm", b"")
    out += ar_member(b"one", b"1", mode=b"177777")
    return out + ar_member(b"#1/0", b"no name")


@seed("ar.semantic__string-offset-mismatch")
def _():
    out = AR + ar_member(b"//", b"first_long_name.o/\nsecond_long_name.o/\n")
    out += ar_member(b"/6", b"offset inside a name")
    out += ar_member(b"/18", b"offset at a terminator")
    return out + ar_member(b"/4000", b"offset past the table")


@seed("ar.malformed__bad-trailer-and-numbers")
def _():
    out = AR + ar_member(b"good.o/", b"good")
    out += ar_member(b"mode.o/", b"data", mode=b"10x9z")
    out += ar_member(b"/notanumber", b"data")
    return out + ar_member(b"trailer.o/", b"data", end=b"'\r")


@seed("ar.truncated__inside-bsd-long-name")
def _():
    out = AR + ar_member(b"x.o", b"whole")
    return out + ar_member(b"#1/40", b"n" * 40 + b"contents")[:60 + 17]


@seed("ar.oversized__string-table-16mib")
def _():
    out = AR + ar_member(b"tiny.o/", b"ok")
    return out + ar_member(b"//", b"some_long_name.o/\n", size=1 << 24)


# ---------------------------------------------------------------- mtree

@seed("mtree.valid__tree-set-devices-digests")
def _():
    formats = ("native", "386bsd", "4bsd", "freebsd", "hpux", "isc", "linux",
               "netbsd", "osf1", "sco", "solaris", "sunos", "svr3", "svr4",
               "ultrix")
    lines = ["#mtree", "/set type=file uid=1000 gid=1000 mode=0644 nlink=1",
             ".  type=dir mode=0755", "    sub\\040dir type=dir mode=u=rwx,go=rx",
             "        file.txt size=12 time=1715941230.5 \\",
             "            cksum=1234567 flags=uchg,nodump",
             "        digests md5digest=" + "0a" * 16 + " sha1digest=" + "1b" * 20
             + " rmd160digest=" + "2c" * 20 + " \\",
             "            sha256digest=" + "3d" * 32 + " sha384digest="
             + "4e" * 48 + " sha512digest=" + "5f" * 64,
             "        link type=link link=file.txt", "    ..",
             "/unset uid gid", "/set uname=user gname=group"]
    lines += ["    dev-%s type=%s device=%s,1,2" % (f, "char" if i % 2 else
              "block", f) for i, f in enumerate(formats)]
    lines += ["    dev-bsdos type=block device=bsdos,1,2,3",
              "    pipe type=fifo optional", "    sock type=socket nochange",
              "..", ""]
    return "\n".join(lines).encode()


@seed("mtree.valid__netbsd-path-last")
def _():
    return (b"#mtree\n"
            b"type=dir mode=0755 uid=0 gid=0 time=1715941230.0 .\n"
            b"type=dir mode=0755 uid=0 gid=0 ./etc\n"
            b"type=file mode=0600 size=3 inode=77 resdevice=linux,8,1 "
            b"sha256=" + b"ab" * 32 + b" ./etc/conf\n"
            b"type=link mode=0777 link=conf ./etc/alias\n"
            b"type=file mode=0644 size=0 ./etc/with\\040space\\011tab\n")


@seed("mtree.boundary__integer-and-time-limits")
def _():
    return (b"#mtree\n"
            b"./s0 type=file size=0 mode=0 uid=0 time=0.0\n"
            b"./s1 type=file size=1 mode=07777 time=-1.999999999\n"
            b"./s2 type=file size=9223372036854775806 time=9223372036854775806\n"
            b"./s3 type=file size=9223372036854775807 time=9223372036854775807.1\n"
            b"./s4 type=file size=9223372036854775808 time=-9223372036854775808\n"
            b"./s5 type=file mode=010000 time=1.1000000000 uid=4294967295\n"
            b"./s6 type=file size=0x7fffffffffffffff gid=0xffffffff nlink=0\n"
            b"./s7 type=char device=0xffffffffffffffff\n"
            b"./" + b"n" * 1024 + b" type=file size=1\n")


@seed("mtree.semantic__duplicate-paths-conflict")
def _():
    return (b"#mtree\n"
            b"..\n..\n"
            b"./a/b type=file size=10 mode=0644\n"
            b"./a/b type=dir link=elsewhere mode=0700 size=99\n"
            b"./a/b uid=5 md5=" + b"00" * 16 + b" md5=" + b"ff" * 16 + b"\n"
            b"./a type=file size=4\n"
            b"./dev type=file device=linux,1,3\n"
            b"./ln type=link\n"
            b"./plain type=file link=not-a-link contents=./missing-content\n")


@seed("mtree.malformed__keywords-escapes-digests")
def _():
    return (b"#mtree\n"
            b"./ok type=file size=1\n"
            b"./esc\\9\\x\\04 type=file\n"
            b"./badtype type=widget\n"
            b"./digest type=file md5digest=12zz sha1digest=abc\n"
            b"./dev type=block device=plan9,1 \n"
            b"./dev2 type=block device=linux,1,2,3,4\n"
            b"./noval type= size mode=rwx time=. unknown=1 =x\n"
            b"/unset type nothing-set\n"
            b"/frobnicate all\n")


@seed("mtree.truncated__continued-digest-line")
def _():
    return (b"#mtree\n/set type=file mode=0644\n"
            b"./one size=1\n"
            b"./two size=2 \\\n   sha512digest=" + b"c3" * 21 + b"c")


@seed("mtree.oversized__huge-size-many-keywords")
def _():
    many = b" ".join(b"tags=t%d" % i for i in range(200))
    return (b"#mtree\n/set type=file uname=user " + many + b"\n"
            b"./huge size=9000000000000000000 nlink=4000000000\n"
            b"./" + b"d/" * 400 + b"leaf size=8000000000000000000\n")


# ---------------------------------------------------------------- warc

def warc(kind, body=b"", uri=None, version=b"1.0", extra=(), length=None,
         date=b"2024-05-17T10:20:30Z", end=b"\r\n\r\n"):
    lines = [b"WARC/" + version, b"WARC-Type: " + kind,
             b"WARC-Record-ID: <urn:uuid:00000000-0000-4000-8000-000000000001>"]
    if date is not None:
        lines.append(b"WARC-Date: " + date)
    if uri is not None:
        lines.append(b"WARC-Target-URI: " + uri)
    lines += list(extra)
    size = b"%d" % len(body) if length is None else length
    lines.append(b"Content-Length: " + size)
    return b"\r\n".join(lines) + b"\r\n\r\n" + body + end


@seed("warc.valid__info-resource-response")
def _():
    http = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
            b"Last-Modified: Fri, 17 May 2024 10:00:00 GMT\r\n\r\n<p>hi</p>")
    out = warc(b"warcinfo", b"software: seedgen\r\nformat: WARC 1.0\r\n",
               extra=[b"Content-Type: application/warc-fields"])
    out += warc(b"resource", b"file contents\n", b"file:///srv/data/a.txt",
                extra=[b"Last-Modified: 2023-01-02T03:04:05Z"])
    out += warc(b"response", http, b"http://example.com/dir/index.html",
                extra=[b"Content-Type: application/http; msgtype=response"])
    return out


@seed("warc.valid__gzip-members-v018-all-types")
def _():
    out = b""
    for kind in (b"request", b"metadata", b"revisit", b"conversion",
                 b"continuation"):
        out += gz(warc(kind, b"skipped record\r\n", b"http://example.com/x",
                       version=b"0.18"))
    out += gz(warc(b"resource", text(300), b"https://example.com/a/b.bin",
                   version=b"0.18"))
    return out + gz(warc(b"response", b"root", b"http://example.com/",
                         version=b"0.18"))


@seed("warc.boundary__versions-lengths-dates")
def _():
    out = warc(b"resource", b"", b"file://a", version=b"0.12",
               date=b"1970-01-01T00:00:00Z")
    out += warc(b"resource", b"1", b"file://b/c", version=b"1.0",
                date=b"2038-01-19T03:14:08Z")
    out += warc(b"resource", b"leap", b"http://h/d", version=b"0.17",
                date=b"2024-02-29T23:59:60Z")
    out += warc(b"resource", b"y", b"u://" + b"p" * 2000,
                date=b"9999-12-31T23:59:59Z")
    return out + warc(b"resource", b"", b"file://last",
                      length=b"9223372036854775807")


@seed("warc.semantic__length-shorter-than-body")
def _():
    out = warc(b"resource", b"dup", b"http://example.com/one",
               extra=[b"WARC-Target-URI: http://example.com/two",
                      b"Content-Length: 1",
                      b"Last-Modified: 2031-01-01T00:00:00Z"], end=b"\r\n\r\n")
    out += warc(b"warcinfo", b"info", b"file:///info/with/uri")
    out += warc(b"resource", b"body is longer than declared",
                b"http://example.com/three", length=b"4")
    return out + warc(b"resource", b"unreached", b"http://example.com/four")


@seed("warc.malformed__uri-space-bad-date")
def _():
    out = warc(b"resource", b"a", b"http://example.com/has space")
    out += warc(b"resource", b"b", b"no-scheme-at-all")
    out += warc(b"mystery", b"c", b"http://example.com/unknown-type")
    return out + warc(b"resource", b"d", b"http://example.com/date",
                      date=b"2024-13-45 25:61", length=b"-1x")


@seed("warc.truncated__inside-second-header")
def _():
    out = warc(b"resource", b"complete\n", b"file:///first.txt")
    second = warc(b"response", b"never", b"http://example.com/second")
    return out + second[:second.index(b"Content-Length") + 9]


@seed("warc.oversized__terabyte-content-length")
def _():
    out = warc(b"metadata", b"m: 1\r\n")
    return out + warc(b"resource", b"few bytes", b"http://example.com/big.iso",
                      length=b"1099511627776")


# ---------------------------------------------------------------- lha

def crc16(data):
    crc = 0
    for byte in data:
        crc ^= byte
        for _bit in range(8):
            crc = (crc >> 1) ^ (0xA001 if crc & 1 else 0)
    return crc


class BitString:
    def __init__(self):
        self.parts = []

    def put(self, value, width):
        if width:
            self.parts.append(format(value, "0%db" % width))

    def to_bytes(self):
        bits = "".join(self.parts)
        bits += "0" * (-len(bits) % 8)
        return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


def put_pt_lengths(w, lengths, width, special):
    used = [i for i, l in enumerate(lengths) if l]
    if len(used) <= 1:
        w.put(0, width)
        w.put(used[0] if used else 0, width)
        return
    n = used[-1] + 1
    w.put(n, width)
    i = 0
    while i < n:
        k = lengths[i]
        i += 1
        if k <= 6:
            w.put(k, 3)
        else:
            w.put((1 << (k - 3)) - 2, k - 3)
        if i == special:
            while i < 6 and lengths[i] == 0:
                i += 1
            w.put((i - 3) & 3, 2)


def lzh_compress(data, wbits, block=1500):
    """Encode for -lh5- (13), -lh6- (15) or -lh7- (16)."""
    pbits = 4 if wbits == 13 else 5
    tokens = lz77(data, 0, len(data), 256, (1 << wbits) - 1)
    w = BitString()
    for at in range(0, len(tokens), block):
        part = tokens[at:at + block]
        cfreq = [0] * 510
        pfreq = [0] * (wbits + 1)
        for t in part:
            if isinstance(t, tuple):
                cfreq[t[0] + 253] += 1
                pfreq[(t[1] - 1).bit_length()] += 1
            else:
                cfreq[t] += 1
        clen = huffman_lengths(cfreq, 16)
        plen = huffman_lengths(pfreq, 16)
        w.put(len(part), 16)
        used = [i for i, l in enumerate(clen) if l]
        if len(used) == 1:
            w.put(0, 5)
            w.put(0, 5)
            w.put(0, 9)
            w.put(used[0], 9)
            ccode = {used[0]: (0, 0)}
        else:
            n = used[-1] + 1
            ops = []
            i = 0
            while i < n:
                if clen[i]:
                    ops.append((clen[i] + 2, 0, 0))
                    i += 1
                    continue
                run = 0
                while i + run < n and clen[i + run] == 0:
                    run += 1
                i += run
                if run == 19:
                    ops += [(0, 0, 0), (1, 15, 4)]
                elif run >= 20:
                    ops.append((2, run - 20, 9))
                elif run >= 3:
                    ops.append((1, run - 3, 4))
                else:
                    ops += [(0, 0, 0)] * run
            tfreq = [0] * 19
            for op in ops:
                tfreq[op[0]] += 1
            tlen = huffman_lengths(tfreq, 16)
            put_pt_lengths(w, tlen, 5, 3)
            tcode = canonical(tlen)
            if len(tcode) == 1:
                tcode = {s: (0, 0) for s in tcode}
            w.put(n, 9)
            for sym, value, width in ops:
                w.put(*tcode[sym])
                w.put(value, width)
            ccode = canonical(clen)
        put_pt_lengths(w, plen, pbits, -1)
        pcode = canonical(plen)
        if len(pcode) == 1:
            pcode = {s: (0, 0) for s in pcode}
        for t in part:
            if isinstance(t, tuple):
                w.put(*ccode[t[0] + 253])
                pos = t[1] - 1
                slot = pos.bit_length()
                w.put(*pcode[slot])
                if slot > 1:
                    w.put(pos - (1 << (slot - 1)), slot - 1)
            else:
                w.put(*ccode[t])
    return w.to_bytes()


def dos_stamp():
    date = (2024 - 1980) << 9 | 5 << 5 | 17
    clock = 10 << 11 | 20 << 5 | 15
    return date, clock


def lha(level, method, name, data=b"", packed=None, exts=(), orig=None,
        comp=None, unix=None, crc=None, sum_delta=0, header_crc=True,
        header_size=None):
    packed = data if packed is None else packed
    orig = len(data) if orig is None else orig
    comp = len(packed) if comp is None else comp
    crc = crc16(data) if crc is None else crc
    date, clock = dos_stamp()
    stamp = struct.pack("<HH", clock, date) if level < 2 else struct.pack(
        "<I", MTIME)
    if level == 0:
        body = (method + struct.pack("<II", comp, orig) + stamp + b"\x20\0"
                + bytes([len(name)]) + name + struct.pack("<H", crc))
        if unix:
            body += b"U\0" + struct.pack("<IHHH", MTIME, *unix)
        return bytes([len(body), (sum(body) + sum_delta) & 255]) + body + packed
    width = 4 if level == 3 else 2
    exts = list(exts)
    if header_crc:
        exts.insert(0, (0, b"\0\0"))
    chain = b""
    for kind, value in exts:
        chain += (1 + len(value) + width).to_bytes(width, "little")
        chain += bytes([kind]) + value
    chain += bytes(width)
    if level == 1:
        body = (method + struct.pack("<II", comp + len(chain) - 2, orig) + stamp
                + b"\x20\1" + bytes([len(name)]) + name
                + struct.pack("<H", crc) + b"U" + chain[:2])
        base = bytes([len(body), (sum(body) + sum_delta) & 255]) + body
    else:
        fixed = (method + struct.pack("<II", comp, orig) + stamp + b"\x20"
                 + bytes([level]) + struct.pack("<H", crc) + b"U")
        if level == 2:
            total = 2 + len(fixed) + len(chain)
            if total & 255 == 0:
                chain += b"\0"
                total += 1
            base = struct.pack("<H", header_size or total) + fixed
        else:
            total = 2 + len(fixed) + 4 + len(chain)
            base = b"\4\0" + fixed + struct.pack("<I", header_size or total)
        base += chain[:width]
    head = bytearray(base + chain[width:])
    if header_crc:
        at = len(base) + 1
        head[at:at + 2] = struct.pack("<H", crc16(head))
    return bytes(head) + packed


@seed("lha.valid__level0-lh5-level1-lh0-symlink")
def _():
    data = text(1200, b"lh5")
    out = lha(0, b"-lh5-", b"dir\\lh5.txt", data, lzh_compress(data, 13, 120),
              unix=(0o100644, 1000, 1000))
    out += lha(0, b"-lhd-", b"link|dir/lh5.txt", unix=(0o120777, 1000, 1000))
    out += lha(1, b"-lhd-", b"", exts=[(2, b"top\xffsub\xff"),
                                       (0x50, struct.pack("<H", 0o040755))])
    out += lha(1, b"-lh0-", b"stored.txt", b"stored data\n",
               exts=[(2, b"top\xff"), (0x50, struct.pack("<H", 0o100600)),
                     (0x51, struct.pack("<HH", 100, 1000)),
                     (0x54, struct.pack("<I", MTIME))])
    return out + b"\0"


@seed("lha.valid__level2-lh7-level3-lh6-extensions")
def _():
    one = text(1500, b"lh7")
    two = text(900, b"lh6")
    ticks = (MTIME + 11644473600) * 10000000
    out = lha(2, b"-lh7-", b"", one, lzh_compress(one, 16), exts=[
        (1, b"lh7.txt"), (2, b"a\xffb\xff"), (0x3F, b"comment"),
        (0x40, struct.pack("<H", 0x21)),
        (0x41, struct.pack("<QQQ", ticks, ticks + 5, ticks + 9)),
        (0x52, b"group"), (0x53, b"user")])
    out += lha(3, b"-lh6-", b"", two, lzh_compress(two, 15), exts=[
        (0x44, struct.pack("<I", 65001)),
        (0x45, "\u65e5\u672c.txt".encode("utf-16-le")),
        (0x46, "dir\uffff".encode("utf-16-le")),
        (0x42, struct.pack("<QQ", len(lzh_compress(two, 15)), len(two))),
        (0x50, struct.pack("<H", 0o100644))])
    return out + b"\0"


@seed("lha.boundary__max-header-single-code-max-match")
def _():
    out = lha(0, b"-lh0-", b"n" * 221, b"", unix=(0o100644, 0, 65535))
    out += lha(0, b"-lh5-", b"one-symbol", b"A", lzh_compress(b"A", 13))
    run = b"Z" * 257
    out += lha(0, b"-lh5-", b"match-256", run, lzh_compress(run, 13))
    far = text(60, b"far") + bytes(8192 - 64) + text(60, b"far")
    out += lha(2, b"-lh5-", b"", far, lzh_compress(far, 13),
               exts=[(1, b"window-edge")])
    return out + lha(2, b"-lh0-", b"", b"x", exts=[(1, b"")]) + b"\0"


@seed("lha.semantic__wrong-sums-and-original-size")
def _():
    data = text(400)
    packed = lzh_compress(data, 13)
    out = lha(0, b"-lh5-", b"bad-crc", data, packed, crc=0x1234)
    out += lha(0, b"-lh5-", b"orig-too-small", data, packed, orig=17)
    out += lha(1, b"-lh0-", b"stored-mismatch", b"12345", orig=500,
               exts=[(1, b"renamed"), (1, b"renamed-again")])
    out += lha(2, b"-lh5-", b"", data, packed, orig=5000,
               exts=[(1, b"orig-too-large")])
    return out + lha(0, b"-lh0-", b"bad-sum", b"abc", sum_delta=9) + b"\0"


@seed("lha.malformed__oversubscribed-tree-bad-extension")
def _():
    w = BitString()
    w.put(50, 16)
    w.put(19, 5)
    for i in range(19):
        w.put(1, 3)
        if i == 2:
            w.put(0, 2)
    w.put(0x1FF, 9)
    w.put(0, 64)
    out = lha(0, b"-lh5-", b"bad-tree", bytes(50), w.to_bytes())
    out += lha(0, b"-lh1-", b"unsupported", b"dynamic huffman")
    bad = bytearray(lha(2, b"-lh0-", b"", b"data", exts=[
        (1, b"name"), (0x41, b"short"), (0x77, b"unknown")], header_crc=False))
    second = 24 + 2 + 1 + 4
    bad[second:second + 2] = b"\2\0"
    return out + bytes(bad) + b"\0"


@seed("lha.truncated__lh7-bitstream")
def _():
    data = text(2000, b"cut")
    packed = lzh_compress(data, 16, 200)
    out = lha(1, b"-lh0-", b"first", b"whole\n")
    whole = lha(2, b"-lh7-", b"", data, packed, exts=[(1, b"cut.txt")])
    return out + whole[:-(len(packed) // 2)]


@seed("lha.oversized__level3-64bit-sizes")
def _():
    out = lha(2, b"-lh0-", b"", b"ok", exts=[(1, b"small")])
    return out + lha(3, b"-lh5-", b"", b"tiny", exts=[
        (1, b"huge.bin"), (0x42, struct.pack("<QQ", 1 << 40, 1 << 60))],
        comp=0xFFFFFFFF, orig=0xFFFFFFFF)


# ---------------------------------------------------------------- cab

def cab_sum(data, value):
    whole = len(data) & ~3
    for (word,) in struct.iter_unpack("<I", data[:whole]):
        value ^= word
    return value ^ int.from_bytes(data[whole:], "big")


def cab(folders, files, reserve=None, prev=None, nxt=None, flags=0,
        sum_xor=0, cab_size=None, data_count=None, block_size=None):
    """folders: (type, [(packed, size)]); files: (name, size, offset, folder, attr)"""
    hres, fres, dres = reserve or (b"", b"", b"")
    extra = b""
    if reserve:
        flags |= 4
        extra += struct.pack("<HBB", len(hres), len(fres), len(dres)) + hres
    for bit, names in ((1, prev), (2, nxt)):
        if names:
            flags |= bit
            extra += names[0] + b"\0" + names[1] + b"\0"
    date, clock = dos_stamp()
    table = b"".join(struct.pack("<IIHHHH", size, off, folder, date, clock, attr)
                     + name + b"\0" for name, size, off, folder, attr in files)
    files_at = 36 + len(extra) + len(folders) * (8 + len(fres))
    pos = files_at + len(table)
    heads = b""
    payload = b""
    for kind, blocks in folders:
        count = len(blocks) if data_count is None else data_count
        heads += struct.pack("<IHH", pos + len(payload), count, kind) + fres
        for packed, size in blocks:
            sizes = struct.pack("<HH", block_size or len(packed), size) + dres
            value = cab_sum(sizes, cab_sum(packed, 0)) ^ sum_xor
            payload += struct.pack("<I", value) + sizes + packed
    total = pos + len(payload) if cab_size is None else cab_size
    head = struct.pack("<4sIIIIIBBHHHHH", b"MSCF", 0, total, 0, files_at, 0, 3,
                       1, len(folders), len(files), flags, 0x1234, 0)
    return head + extra + heads + table + payload


def mszip(data):
    blocks = []
    for i in range(0, len(data), 32768):
        chunk = data[i:i + 32768]
        if i:
            c = zlib.compressobj(9, zlib.DEFLATED, -15, 8, 0,
                                 data[i - 32768:i])
        else:
            c = zlib.compressobj(9, zlib.DEFLATED, -15)
        blocks.append((b"CK" + c.compress(chunk) + c.flush(), len(chunk)))
    return blocks


def at_least_two(freqs):
    if sum(1 for f in freqs if f) == 1:
        freqs[1 if freqs[0] else 0] = 1
    return freqs


class Lzx:
    """LZX encoder for a single CFDATA frame of at most 32 KiB."""
    SLOTS = {15: 30, 16: 32, 17: 34, 18: 36, 19: 38, 20: 42, 21: 50}

    def __init__(self, window, e8_size=0):
        self.out = bytearray()
        self.bits = BitString()
        self.slots = []
        base = 0
        for s in range(self.SLOTS[window]):
            extra = 0 if s < 4 else min(17, s // 2 - 1)
            self.slots.append((base, extra))
            base += 1 << extra
        self.main = [0] * (256 + 8 * len(self.slots))
        self.length = [0] * 249
        self.recent = [1, 1, 1]
        self.bits.put(1 if e8_size else 0, 1)
        if e8_size:
            self.bits.put(e8_size, 32)

    def flush(self, force=False):
        bits = "".join(self.bits.parts)
        if force and len(bits) % 16 == 0:
            bits += "0" * 16
        bits += "0" * (-len(bits) % 16)
        for i in range(0, len(bits), 16):
            self.out += struct.pack("<H", int(bits[i:i + 16], 2))
        self.bits = BitString()

    def tree(self, old, new):
        ops = []
        i = 0
        while i < len(new):
            run = 0
            while i + run < len(new) and new[i + run] == 0:
                run += 1
            if run >= 20:
                run = min(run, 51)
                ops.append((18, run - 20, 5))
                i += run
            elif run >= 4:
                ops.append((17, run - 4, 4))
                i += run
            else:
                ops.append(((old[i] - new[i]) % 17, 0, 0))
                i += 1
        freqs = [0] * 20
        for op in ops:
            freqs[op[0]] += 1
        lengths = huffman_lengths(at_least_two(freqs), 15)
        for l in lengths:
            self.bits.put(l, 4)
        codes = canonical(lengths)
        for sym, value, width in ops:
            self.bits.put(*codes[sym])
            self.bits.put(value, width)

    def compressed(self, tokens, aligned=False):
        items = []
        size = 0
        mfreq = [0] * len(self.main)
        lfreq = [0] * 249
        afreq = [1] * 8
        for t in tokens:
            if not isinstance(t, tuple):
                items.append((t, None, 0, 0))
                mfreq[t] += 1
                size += 1
                continue
            n, dist = t
            size += n
            r = self.recent
            value = extra = 0
            if dist in r:
                slot = r.index(dist)
                r[0], r[slot] = r[slot], r[0]
            else:
                want = dist + 2
                slot = max(i for i, s in enumerate(self.slots) if s[0] <= want)
                extra = self.slots[slot][1]
                value = want - self.slots[slot][0]
                self.recent = [dist, r[0], r[1]]
            sym = 256 + slot * 8 + min(n - 2, 7)
            tail = n - 9 if n >= 9 else None
            mfreq[sym] += 1
            if tail is not None:
                lfreq[tail] += 1
            if extra >= 3:
                afreq[value & 7] += 1
            items.append((sym, tail, value, extra))
        main = huffman_lengths(at_least_two(mfreq), 16)
        length = huffman_lengths(at_least_two(lfreq), 16)
        self.bits.put(2 if aligned else 1, 3)
        self.bits.put(size, 24)
        alens = huffman_lengths(afreq, 7)
        acodes = canonical(alens)
        if aligned:
            for l in alens:
                self.bits.put(l, 3)
        self.tree(self.main[:256], main[:256])
        self.tree(self.main[256:], main[256:])
        self.tree(self.length, length)
        self.main, self.length = main, length
        mcodes, lcodes = canonical(main), canonical(length)
        for sym, tail, value, extra in items:
            self.bits.put(*mcodes[sym])
            if tail is not None:
                self.bits.put(*lcodes[tail])
            if aligned and extra >= 3:
                self.bits.put(value >> 3, extra - 3)
                self.bits.put(*acodes[value & 7])
            else:
                self.bits.put(value, extra)

    def stored(self, data):
        self.bits.put(3, 3)
        self.bits.put(len(data), 24)
        self.flush(force=True)
        self.out += struct.pack("<III", *self.recent) + pad(data, 2)

    def finish(self):
        self.flush()
        return bytes(self.out)


def e8_encode(data, size):
    out = bytearray(data)
    i = 0
    while i < len(out) - 10:
        if out[i] != 0xE8:
            i += 1
            continue
        rel = struct.unpack_from("<i", out, i + 1)[0]
        if -i <= rel < size - i:
            struct.pack_into("<i", out, i + 1, rel + i)
        elif size - i <= rel < size:
            struct.pack_into("<i", out, i + 1, rel - size)
        i += 5
    return bytes(out)


def lzx_tokens(data, start, end, window):
    return lz77(data, start, end, 257, (1 << window) - 3)


@seed("cab.valid__stored-reserve-prev-next-utf8")
def _():
    one, two = b"first stored file\n", b"second stored file\n"
    return cab([(0, [(one + two, len(one + two))]), (0, [(b"folder 2", 8)])],
               [(b"dir\\one.txt", len(one), 0, 0, 0x20),
                ("\u00fcn\u00ef.txt".encode(), len(two), len(one), 0, 0xA1),
                (b"run.exe", 8, 0, 1, 0x40)],
               reserve=(b"HEADRES!", b"FOLD", b"DATA"),
               prev=(b"prev.cab", b"Disk 1"), nxt=(b"next.cab", b"Disk 3"))


@seed("cab.valid__mszip-history-across-blocks")
def _():
    data = text(2000, b"zip") * 20
    return cab([(1, mszip(data))], [(b"a.txt", 30000, 0, 0, 0x20),
                                    (b"spans.txt", 10000, 30000, 0, 0x20)])


@seed("cab.valid__lzx-verbatim-e8-translation")
def _():
    code = b"".join(b"\x55\x8b\xec\xe8" + struct.pack("<i", 900 - i * 11)
                    + b"\x5d\xc3\x90" + bytes([i]) for i in range(80))
    size = len(code)
    enc = Lzx(16, e8_size=size)
    moved = e8_encode(code, size)
    enc.compressed(lzx_tokens(moved, 0, size, 16))
    return cab([(3 | 16 << 8, [(enc.finish(), size)])],
               [(b"code.bin", size, 0, 0, 0x20)])


@seed("cab.valid__lzx-aligned-stored-verbatim-blocks")
def _():
    data = text(1500, b"al") + bytes(range(255)) + text(1500, b"vb")
    enc = Lzx(21)
    enc.compressed(lzx_tokens(data, 0, 1500, 21), aligned=True)
    enc.stored(data[1500:1755])
    enc.compressed(lzx_tokens(data, 1755, len(data), 21))
    return cab([(3 | 21 << 8, [(enc.finish(), len(data))])],
               [(b"aligned.txt", 1500, 0, 0, 0x20),
                (b"rest.bin", len(data) - 1500, 1500, 0, 0x20)])


@seed("cab.boundary__mszip-32768-and-32769")
def _():
    full = text(1024, b"k") * 32
    return cab([(1, mszip(full[:-1])), (1, mszip(full)), (1, mszip(full + b"!"))],
               [(b"minus-one", 32767, 0, 0, 0x20), (b"exact", 32768, 0, 1, 0x20),
                (b"plus-one", 32769, 0, 2, 0x20)])


@seed("cab.boundary__lzx-min-window-max-match-empty-file")
def _():
    data = b"Q" + b"Q" * 257 + bytes(514) + b"end"
    enc = Lzx(15)
    enc.compressed([data[0]])
    enc.compressed([(257, 1)])
    enc.compressed(lzx_tokens(data, 258, len(data), 15), aligned=True)
    size = len(data)
    return cab([(3 | 15 << 8, [(enc.finish(), size)])],
               [(b"empty", 0, 0, 0, 0x20), (b"one", 1, 0, 0, 0x20),
                (b"n" * 255, size - 1, 1, 0, 0x20),
                (b"empty-at-end", 0, size, 0, 0x20)])


@seed("cab.semantic__checksum-and-folder-size-conflict")
def _():
    data = text(200)
    return cab([(0, [(data, 200)]), (1, mszip(text(500)))],
               [(b"short.txt", 100, 0, 0, 0x20),
                (b"past-folder-end", 4000, 100, 0, 0x20),
                (b"continued", 900, 0, 0xFFFE, 0x20)],
               sum_xor=0x5A5A5A5A, cab_size=64)


@seed("cab.malformed__mszip-signature-and-deflate")
def _():
    good = mszip(text(300))[0][0]
    return cab([(0, [(b"fine", 4)]), (1, [(b"KC" + good[2:], 300)]),
                (1, [(b"CK\x07" + good[3:], 300)]), (2 | 0x1200, [(b"qtm!", 9)])],
               [(b"fine.txt", 4, 0, 0, 0x20), (b"signature", 300, 0, 1, 0x20),
                (b"block-type", 300, 0, 2, 0x20), (b"quantum", 9, 0, 3, 0x20)])


@seed("cab.truncated__lzx-inside-aligned-block")
def _():
    data = text(3000, b"cut")
    enc = Lzx(18)
    enc.compressed(lzx_tokens(data, 0, len(data), 18), aligned=True)
    packed = enc.finish()
    whole = cab([(3 | 18 << 8, [(packed, len(data))])],
                [(b"cut.txt", len(data), 0, 0, 0x20)])
    return whole[:-(len(packed) // 3)]


@seed("cab.oversized__two-gib-file-65535-blocks")
def _():
    return cab([(0, [(text(64), 0x8000)])],
               [(b"huge.bin", 0x7FFF0000, 0, 0, 0x20)],
               cab_size=0xFFFFFFFF, data_count=0xFFFF, block_size=0x8000)


# ---------------------------------------------------------------- output

def main():
    if len(sys.argv) != 2:
        print("usage: %s OUTPUT_DIR" % sys.argv[0], file=sys.stderr)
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
        except Exception as error:
            print("%s: %s: %s" % (name, type(error).__name__, error),
                  file=sys.stderr)
    print("wrote %d of %d seeds" % (written, len(SEEDS)))
    return 0 if written else 1


if __name__ == "__main__":
    sys.exit(main())
```