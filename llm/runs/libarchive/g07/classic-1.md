```python
#!/usr/bin/env python3
"""Generate deterministic libarchive fuzzing seeds into sys.argv[1]."""
import base64
import hashlib
import os
import struct
import sys
import zlib

MTIME = 1700000000
SEEDS = []


def seed(name):
    def register(func):
        SEEDS.append((name, func))
        return func
    return register


def le16(n):
    return struct.pack("<H", n)


def le32(n):
    return struct.pack("<I", n)


def pad(data, n):
    return data + b"\0" * (-len(data) % n)


TEXT = (b"The quick brown fox jumps over the lazy dog. "
        b"The lazy dog sleeps; the quick brown fox runs away.\n") * 6


# ------------------------------------------------- shared compression helpers

class Bits:
    """MSB-first bit writer."""

    def __init__(self):
        self.parts = []
        self.count = 0

    def put(self, value, width):
        if width:
            self.parts.append(format(value, "0%db" % width))
            self.count += width

    def align(self, n):
        self.put(0, -self.count % n)

    def tobytes(self):
        s = "".join(self.parts)
        s += "0" * (-len(s) % 8)
        return int(s, 2).to_bytes(len(s) // 8, "big") if s else b""


def swap_pairs(data):
    out = bytearray(data)
    out[0::2], out[1::2] = data[1::2], data[0::2]
    return bytes(out)


def complete_lengths(used, size):
    """Near-uniform lengths that form a complete prefix code."""
    syms = set(used)
    for extra in range(size):
        if len(syms) >= 2:
            break
        syms.add(extra)
    syms = sorted(syms)
    k = (len(syms) - 1).bit_length()
    short = (1 << k) - len(syms)
    lens = [0] * size
    for i, s in enumerate(syms):
        lens[s] = k - 1 if i < short else k
    return lens


def canonical(lens):
    codes = {}
    code = 0
    for width in range(1, max(lens) + 1):
        for sym, length in enumerate(lens):
            if length == width:
                codes[sym] = (code, width)
                code += 1
        code <<= 1
    return codes


def lz_tokens(data, start, end, maxlen, maxdist):
    """Greedy LZ77. Literals are ints, matches are (length, distance)."""
    last = {}
    for i in range(max(0, start - 4096), start):
        last[data[i:i + 3]] = i
    tokens = []
    i = start
    while i < end:
        key = data[i:i + 3]
        prev = last.get(key)
        length = 0
        if prev is not None and i + 3 <= end and i - prev <= maxdist:
            limit = min(maxlen, end - i)
            while length < limit and data[prev + length] == data[i + length]:
                length += 1
        if length >= 3:
            tokens.append((length, i - prev))
            step = length
        else:
            tokens.append(data[i])
            step = 1
        for j in range(i, i + step):
            last[data[j:j + 3]] = j
        i += step
    return tokens


# ------------------------------------------------------------------------ tar

USTAR = b"ustar\x0000"
GNU = b"ustar  \0"


def b256(n, width):
    raw = bytearray(n.to_bytes(width, "big", signed=True))
    raw[0] |= 0x80
    return bytes(raw)


def octal(n, width):
    if isinstance(n, bytes):
        return n.ljust(width, b"\0")[:width]
    return b"%0*o\0" % (width - 1, n)


def th(name, size=0, typ=b"0", link=b"", magic=USTAR, prefix=b"", mode=0o644,
       uid=1000, gid=1000, mtime=MTIME, dev=(0, 0), tail=None, sum_delta=0):
    h = bytearray(512)

    def put(off, value, width):
        value = value[:width]
        h[off:off + len(value)] = value

    put(0, name, 100)
    put(100, octal(mode, 8), 8)
    put(108, octal(uid, 8), 8)
    put(116, octal(gid, 8), 8)
    put(124, octal(size, 12), 12)
    put(136, octal(mtime, 12), 12)
    put(148, b" " * 8, 8)
    put(156, typ, 1)
    put(157, link, 100)
    if magic:
        put(257, magic, 8)
        put(265, b"user", 32)
        put(297, b"group", 32)
        put(329, octal(dev[0], 8), 8)
        put(337, octal(dev[1], 8), 8)
        put(345, tail if tail is not None else prefix,
            167 if tail is not None else 155)
    put(148, b"%06o\0 " % (sum(h) + sum_delta), 8)
    return bytes(h)


def tf(name, data=b"", **kw):
    kw.setdefault("size", len(data))
    return th(name, **kw) + pad(data, 512)


def pax_record(key, value):
    if isinstance(key, str):
        key = key.encode()
    if isinstance(value, str):
        value = value.encode()
    body = b" " + key + b"=" + value + b"\n"
    n = len(body)
    while n != len(body) + len(str(n)):
        n = len(body) + len(str(n))
    return str(n).encode() + body


def pax(records, typ=b"x"):
    data = b"".join(pax_record(k, v) for k, v in records)
    return tf(b"PaxHeaders/entry", data, typ=typ)


TAR_END = b"\0" * 1024


def gnu_sparse_parts(chunks, realsize):
    """Return the GNU header tail and the extension blocks."""
    def entry(c):
        return octal(c[0], 12) + octal(c[1], 12)

    first, rest = chunks[:4], chunks[4:]
    tail = octal(MTIME, 12) + octal(MTIME, 12) + octal(0, 12) + b"\0" * 5
    tail += b"".join(entry(c) for c in first).ljust(96, b"\0")
    tail += (b"\1" if rest else b"\0") + octal(realsize, 12)
    ext = b""
    while rest:
        now, rest = rest[:21], rest[21:]
        block = b"".join(entry(c) for c in now).ljust(504, b"\0")
        ext += (block + (b"\1" if rest else b"\0")).ljust(512, b"\0")
    return tail, ext


@seed("tar.valid__ustar-types-then-concatenated-v7")
def tar_types():
    out = tf(b"dir/", typ=b"5", mode=0o755)
    out += tf(b"file.txt", b"hello ustar\n", prefix=b"some/long/prefix")
    out += tf(b"hard", typ=b"1", link=b"some/long/prefix/file.txt")
    out += tf(b"sym", typ=b"2", link=b"file.txt", mode=0o777)
    out += tf(b"chr", typ=b"3", dev=(1, 3))
    out += tf(b"blk", typ=b"4", dev=(8, 1))
    out += tf(b"fifo", typ=b"6")
    out += tf(b"contiguous", b"type seven", typ=b"7")
    out += TAR_END
    out += tf(b"v7dir/", typ=b"\0", magic=b"", mode=0o755)
    out += tf(b"v7dir/old", b"seventh edition\n", typ=b"\0", magic=b"")
    return out + TAR_END


@seed("tar.valid__gnu-longname-longlink-sparse-extension")
def tar_gnu():
    longname = b"gnu/" + b"n" * 130 + b"/file"
    longlink = b"target/" + b"l" * 140
    out = tf(b"volume-label", typ=b"V", magic=GNU)
    out += tf(b"././@LongLink", longlink + b"\0", typ=b"K", magic=GNU)
    out += tf(b"././@LongLink", longname + b"\0", typ=b"L", magic=GNU)
    out += tf(longname[:100], typ=b"2", link=longlink[:100], magic=GNU)
    chunks = [(i * 2048, 512) for i in range(6)] + [(12288, 0)]
    body = b"".join(bytes([65 + i]) * 512 for i in range(6))
    tail, ext = gnu_sparse_parts(chunks, 12288)
    out += th(b"sparse.bin", len(body), typ=b"S", magic=GNU, tail=tail)
    out += ext + body
    out += tf(b"base256", b"binary numbers", magic=GNU,
              size=b256(14, 12), uid=b256(3000000, 8), mtime=b256(-86400, 12))
    return out + TAR_END


@seed("tar.valid__pax-xattr-acl-sparse-1-0")
def tar_pax():
    out = pax([("comment", "global"), ("gname", "staff")], b"g")
    out += pax([
        ("path", "pax/\u00fcn\u00efcode-\u65e5\u672c.txt"),
        ("mtime", "1700000000.123456789"),
        ("atime", "1700000001.5"),
        ("ctime", "1700000002.25"),
        ("LIBARCHIVE.creationtime", "1600000000.75"),
        ("uid", "2097152"),
        ("uname", "user"),
        ("SCHILY.dev", "2049"),
        ("SCHILY.ino", "1234"),
        ("SCHILY.nlink", "1"),
        ("SCHILY.fflags", "nodump"),
        ("SCHILY.acl.access",
         "user::rw-,user:lp:r-x:71,group::r--,mask::r-x,other::---"),
        ("SCHILY.xattr.user.raw", b"raw\0value"),
        ("LIBARCHIVE.xattr.user.b64%20key", base64.b64encode(b"\1\2\3\4")),
    ])
    out += tf(b"fallback.txt", b"pax body\n")
    out += pax([("SCHILY.acl.ace",
                 "owner@:rwxp--aARWcCos:-------:allow,"
                 "everyone@:r-----a-R-c--s:-------:allow")])
    out += tf(b"nfs4-acl", b"ace")
    smap = pad(b"3\n0\n512\n4096\n512\n8192\n0\n", 512)
    body = smap + b"A" * 512 + b"B" * 512
    out += pax([
        ("GNU.sparse.major", "1"), ("GNU.sparse.minor", "0"),
        ("GNU.sparse.name", "sparse-one-zero"),
        ("GNU.sparse.realsize", "8192"),
    ])
    out += tf(b"GNUSparseFile.0/sparse-one-zero", body)
    return out + TAR_END


def apple_double():
    finder = b"TEXTttxt" + b"\0" * 24
    fork = b"resource fork data"
    head = struct.pack(">II16sH", 0x00051607, 0x00020000,
                       b"Mac OS X        ", 2)
    head += struct.pack(">III", 9, 50, len(finder))
    head += struct.pack(">III", 2, 50 + len(finder), len(fork))
    return head + finder + fork


@seed("tar.valid__solaris-acl-mac-metadata-sparse-0-x")
def tar_solaris_mac():
    acl = (b"1000005\0user::rwx,user:lp:--x:71,group::r-x,"
           b"mask:r-x,other:r--\0")
    out = tf(b"acl", acl, typ=b"A")
    out += tf(b"with-acl", b"solaris acl")
    out += tf(b"mac/._doc", apple_double())
    out += tf(b"mac/doc", b"document with AppleDouble metadata")
    out += pax([
        ("GNU.sparse.size", "3072"), ("GNU.sparse.numblocks", "2"),
        ("GNU.sparse.name", "sparse-zero-one"),
        ("GNU.sparse.map", "0,512,2048,1024"),
    ])
    out += tf(b"sparse01", b"1" * 1536)
    out += pax([
        ("GNU.sparse.size", "2048"), ("GNU.sparse.numblocks", "2"),
        ("GNU.sparse.offset", "0"), ("GNU.sparse.numbytes", "10"),
        ("GNU.sparse.offset", "1024"), ("GNU.sparse.numbytes", "20"),
    ])
    out += tf(b"sparse00", b"0" * 30)
    out += pax([("SUN.holesdata", " 0 512 1024 1536"),
                ("SCHILY.realsize", "1536")])
    out += tf(b"sun-holes", b"D" * 512 + b"\0" * 512 + b"E" * 512)
    return out + TAR_END


@seed("tar.boundary__base256-limits-sparse-offset-overflow")
def tar_boundary_numbers():
    out = tf(b"max-ids", b"x", magic=GNU, uid=b256(2 ** 54 - 1, 8),
             gid=b256(2 ** 31, 8), mtime=b256(2 ** 63 - 1, 12))
    out += tf(b"max-octal", b"", magic=GNU, uid=b"77777777",
              gid=b"7777777\0", mtime=b"777777777777")
    top = 2 ** 63 - 1
    # The end of the last chunk is exactly one past INT64_MAX.
    tail, ext = gnu_sparse_parts(
        [(0, 512), (b256(top - 511, 12), 512)], b256(top, 12))
    out += th(b"sparse-edge", 1024, typ=b"S", magic=GNU, tail=tail)
    return out + ext + b"S" * 1024 + TAR_END


@seed("tar.boundary__full-name-fields-block-edges")
def tar_boundary_names():
    out = tf(b"n" * 100, b"", prefix=b"p" * 155)
    out += tf(b"l" * 99, typ=b"2", link=b"t" * 100)
    for size in (1, 511, 512, 513):
        out += tf(b"size-%d" % size, b"z" * size)
    # Record lengths around the change from two to three digits.
    out += pax([("comment", "c" * n) for n in (0, 86, 87, 88, 89)]
               + [("path", "q" * 256)])
    out += tf(b"short", b"pax edges")
    return out + TAR_END


@seed("tar.semantic__pax-size-conflict-and-bad-checksum")
def tar_semantic():
    out = pax([("size", "1024"), ("path", "one"), ("path", "two")])
    out += th(b"size-conflict", 10) + b"C" * 1024
    out += tf(b"hardlink-with-body", b"link body", typ=b"1", link=b"two")
    out += tf(b"dir-with-body/", b"directory body", typ=b"5")
    out += pax([
        ("GNU.sparse.major", "1"), ("GNU.sparse.minor", "0"),
        ("GNU.sparse.realsize", "100"),
    ])
    out += tf(b"sparse-conflict",
              pad(b"2\n2048\n512\n0\n512\n", 512) + b"R" * 1024)
    out += tf(b"bad-checksum", b"still readable", sum_delta=7)
    return out + TAR_END


@seed("tar.malformed__pax-records-and-sparse-map")
def tar_malformed():
    out = tf(b"good", b"ok")
    out += pax([("mtime", "12x.9y"), ("LIBARCHIVE.xattr.k", "***"),
                ("SCHILY.acl.access", "user:::bogus,,mask"),
                ("SUN.holesdata", "0 a b")])
    out += tf(b"bad-values", b"abc")
    out += pax([("GNU.sparse.major", "1"), ("GNU.sparse.minor", "0"),
                ("GNU.sparse.realsize", "1024")])
    out += tf(b"bad-map", pad(b"2\n0\nfive\n", 512) + b"M" * 512)
    out += tf(b"PaxHeaders/bad", b"12 path=abc\n9 noequal\n0x5 a=b\n",
              typ=b"x")
    out += tf(b"after-bad-pax", b"abc")
    return out + TAR_END


@seed("tar.truncated__inside-sparse-extension-header")
def tar_truncated():
    chunks = [(i * 1024, 512) for i in range(30)]
    tail, ext = gnu_sparse_parts(chunks, 30 * 1024)
    out = tf(b"before", b"complete entry", magic=GNU)
    out += th(b"cut", 30 * 512, typ=b"S", magic=GNU, tail=tail)
    return out + ext[:512 + 100]


@seed("tar.oversized__sparse-map-entry-count")
def tar_oversized():
    out = tf(b"before", b"complete entry")
    out += pax([
        ("GNU.sparse.major", "1"), ("GNU.sparse.minor", "0"),
        ("GNU.sparse.name", "huge-map"), ("GNU.sparse.realsize", "4096"),
        ("size", "8589934592"),
    ])
    out += th(b"huge-map", 0)
    return out + pad(b"99999999\n0\n512\n1024\n512\n", 512) + b"H" * 512


# ----------------------------------------------------------------------- cpio

def newc(name, data=b"", mode=0o100644, ino=1, nlink=1, magic=b"070701",
         check=0, size=None, namesize=None, rdev=(0, 0)):
    raw = name + b"\0"
    fields = (ino, mode, 1000, 1000, nlink, MTIME,
              len(data) if size is None else size, 8, 1, rdev[0], rdev[1],
              len(raw) if namesize is None else namesize, check)
    head = magic + b"".join(b"%08x" % f for f in fields)
    return pad(head + raw, 4) + pad(data, 4)


def odc(name, data=b"", mode=0o100644, ino=1, nlink=1):
    raw = name + b"\0"
    head = b"070707" + b"".join(
        b"%06o" % f for f in (1, ino, mode, 1000, 1000, nlink, 0))
    head += b"%011o%06o%011o" % (MTIME, len(raw), len(data))
    return head + raw + data


def oldbin(name, data=b"", mode=0o100644, ino=1, nlink=1, big=False):
    raw = name + b"\0"
    e = ">" if big else "<"

    def long_(n):
        return struct.pack(e + "HH", n >> 16, n & 0xFFFF)

    head = struct.pack(e + "8H", 0o070707, 1, ino, mode, 100, 100, nlink, 0)
    head += long_(MTIME) + struct.pack(e + "H", len(raw)) + long_(len(data))
    return head + pad(raw, 2) + pad(data, 2)


def rpm_header(entries):
    index = store = b""
    for tag, text in entries:
        index += struct.pack(">IIII", tag, 6, len(store), 1)
        store += text + b"\0"
    return (b"\x8e\xad\xe8\x01\0\0\0\0"
            + struct.pack(">II", len(entries), len(store)) + index + store)


@seed("cpio.valid__newc-hardlinks-inside-rpm")
def cpio_newc():
    lead = b"\xed\xab\xee\xdb\x03\x00" + struct.pack(">HH", 0, 1)
    lead += b"pkg-1.0-1".ljust(66, b"\0") + struct.pack(">HH", 1, 5)
    lead = lead.ljust(96, b"\0")
    out = pad(lead + rpm_header([(1000, b"signature")]), 8)
    out += rpm_header([(1000, b"pkg"), (1001, b"1.0"), (1124, b"cpio")])
    out += newc(b"usr", mode=0o040755, ino=2, nlink=2)
    out += newc(b"usr/a", ino=3, nlink=2)
    out += newc(b"usr/b", b"shared data", ino=3, nlink=2)
    out += newc(b"usr/link", b"a", mode=0o120777, ino=4)
    out += newc(b"usr/null", mode=0o020666, ino=5, rdev=(1, 3))
    return out + newc(b"TRAILER!!!", mode=0, ino=0)


@seed("cpio.valid__old-binary-big-endian")
def cpio_bin_be():
    out = oldbin(b"dir", mode=0o040755, ino=2, nlink=2, big=True)
    out += oldbin(b"dir/odd", b"odd", ino=3, big=True)
    out += oldbin(b"dir/even", b"even", ino=4, big=True)
    out += oldbin(b"dir/symlink", b"odd", mode=0o120777, ino=5, big=True)
    return out + oldbin(b"TRAILER!!!", mode=0, ino=0, big=True)


@seed("cpio.boundary__afio-large-ascii-limits")
def cpio_afio():
    def afio(name, data=b"", ino=1, mtime=MTIME, uid=1000):
        raw = name + b"\0"
        head = b"070727%08x%016xm%06o" % (1, ino, 0o100644)
        head += b"%08x%08x%08x%08x" % (1, uid, 1000, 0)
        head += b"%016xn%04x%04x%04xs%016x:" % (
            mtime, len(raw), 0, 0, len(data))
        return head + raw + data

    out = afio(b"zero", ino=0, mtime=0, uid=0)
    out += afio(b"one", b"1", ino=2 ** 63 - 1, mtime=2 ** 63 - 1,
                uid=2 ** 32 - 1)
    out += afio(b"n" * 1023, b"name", ino=2 ** 64 - 1, mtime=2 ** 32)
    out += afio(b"", b"empty name", ino=2 ** 63)
    return out + afio(b"TRAILER!!!", ino=0)


@seed("cpio.semantic__crc-wrong-sum-hardlink-conflict")
def cpio_semantic():
    crc = b"070702"
    data = b"checksummed"
    out = newc(b"good-sum", data, magic=crc, check=sum(data), ino=1)
    out += newc(b"bad-sum", data, magic=crc, check=sum(data) + 1, ino=2)
    out += newc(b"first", b"abc", magic=crc, check=0, ino=7, nlink=2)
    out += newc(b"second", b"different size", magic=crc, ino=7, nlink=2,
                mode=0o040755)
    out += newc(b"third", magic=crc, ino=7, nlink=2)
    return out + newc(b"TRAILER!!!", b"data", magic=crc, mode=0, ino=0)


@seed("cpio.malformed__odc-garbage-before-header")
def cpio_malformed():
    out = odc(b"first", b"good entry")
    out += b"garbage 0707 07070 070707zz" + b"0" * 50
    out += odc(b"resynced", b"found again", ino=2)
    bad = bytearray(odc(b"bad-digits", b"abc", ino=3))
    bad[18:24] = b"10x9-4"
    return out + bytes(bad) + odc(b"TRAILER!!!", mode=0, ino=0)


@seed("cpio.truncated__old-binary-little-endian-header")
def cpio_truncated():
    out = oldbin(b"whole", b"complete", ino=2)
    out += oldbin(b"link", b"whole", mode=0o120777, ino=3)
    return out + oldbin(b"cut-in-header", b"never", ino=4)[:19]


@seed("cpio.oversized__newc-symlink-one-mebibyte")
def cpio_oversized():
    out = newc(b"file", b"small", ino=2)
    return out + newc(b"link", b"short-target", mode=0o120777, ino=3,
                      size=1048576)


# ------------------------------------------------------------------------- ar

def arh(name, size, mode=0o100644):
    return b"%-16s%-12d%-6d%-6d%-8o%-10d`\n" % (
        name, MTIME, 1000, 1000, mode, size)


def arm(name, data, **kw):
    return arh(name, len(data), **kw) + data + b"\n" * (len(data) & 1)


AR = b"!<arch>\n"


@seed("ar.valid__gnu-symbol-and-string-table")
def ar_valid():
    names = b"a_very_long_member_name.o/\nanother_long_member_name.o/\n"
    second = names.index(b"another")
    symbols = struct.pack(">III", 2, 8, 8) + b"main\0helper\0"
    out = AR + arm(b"/", symbols) + arm(b"//", names)
    out += arm(b"/0", b"object one")
    out += arm(b"/%d" % second, b"object two!")
    return out + arm(b"short.o/", b"short name")


@seed("ar.boundary__bsd-name-length-equals-size")
def ar_boundary():
    out = AR + arm(b"#1/12", b"name-only.o\0")
    out += arm(b"#1/12", b"name-plus1.oX")
    out += arm(b"sixteen-chars-nm", b"")
    out += arm(b"#1/1", b"n")
    return out + arm(b"#1/13", b"one-too-long")


@seed("ar.semantic__gnu-name-offset-past-table")
def ar_semantic():
    names = b"first_long_member_name.o/\n"
    out = AR + arm(b"//", names) + arm(b"/0", b"fine")
    out += arm(b"/6", b"offset in the middle of a name")
    return out + arm(b"/%d" % (len(names) + 1), b"offset beyond the table")


@seed("ar.malformed__bsd-symdef-then-bad-trailer")
def ar_malformed():
    symdef = struct.pack("<IIII", 8, 0, 88, 5) + b"main\0\0\0\0"
    out = AR + arm(b"__.SYMDEF", symdef) + arm(b"ok.o", b"fine")
    bad = bytearray(arm(b"bad.o", b"data"))
    bad[40:48] = b"9x8     "
    bad[58:60] = b"'\r"
    return out + bytes(bad)


@seed("ar.truncated__inside-bsd-long-name")
def ar_truncated():
    out = AR + arm(b"whole.o", b"complete")
    body = b"a_long_bsd_member_name_that_is_cut.o" + b"data"
    return out + arm(b"#1/36", body)[:60 + 17]


@seed("ar.oversized__string-table-size")
def ar_oversized():
    return (AR + arm(b"first.o/", b"data") + arh(b"//", 16777216)
            + b"tiny_table_entry.o/\n")


# ---------------------------------------------------------------------- mtree

def digest(name, data=b"content"):
    return hashlib.new(name, data).hexdigest()


@seed("mtree.valid__hierarchy-set-unset-all-types")
def mtree_valid():
    return ("""#mtree v2.0
# comment line
/set type=file uid=0 gid=0 uname=root gname=wheel mode=0644 nlink=1
.               type=dir mode=0755 nlink=3 time=1700000000.123456789
    file\\040one  size=7 time=1700000000.5 flags=uchg,nodump \\
                cksum=1234567 md5digest=%s \\
                sha1digest=%s
    link        type=link mode=0777 link=file\\040one
/unset uname gname
    sub         type=dir mode=u=rwx,go=rx
        fifo    type=fifo mode=0600
        sock    type=socket
        tty     type=char device=linux,4,64
        disk    type=block device=0x801
        opt     optional nochange ignore
    ..
..
""" % (digest("md5"), digest("sha1"))).encode()


@seed("mtree.valid__netbsd-path-last-no-signature")
def mtree_form_d():
    return ("""type=dir mode=0755 uid=0 gid=0 time=1700000000.0 ./etc
type=file mode=0644 size=7 sha256digest=%s ./etc/passwd
type=file mode=0600 size=7 sha384digest=%s ./etc/shadow
type=file mode=0644 size=7 sha512digest=%s ./etc/group
type=link mode=0777 link=passwd ./etc/alias
type=file inode=42 resdevice=native,8,1 nlink=2 ./etc/hosts
""" % (digest("sha256"), digest("sha384"), digest("sha512"))).encode()


@seed("mtree.boundary__device-packing-and-integer-limits")
def mtree_boundary():
    return b"""#mtree
./t0 type=file size=0 time=0.0 uid=0 gid=0 mode=0
./t1 type=file size=1 time=9223372036854775807.999999999 mode=07777
./t2 type=file uid=9223372036854775807 gid=9223372036854775808 mode=010000
./t3 type=file time=-9223372036854775808.1000000000 uid=-1
./d0 type=char device=netbsd,4095,1048575
./d1 type=char device=netbsd,4096,1048576
./d2 type=char device=freebsd,255,4294902015
./d3 type=char device=bsdos,255,15,255
./d4 type=char device=bsdos,4095,4095,255
./d5 type=block device=386bsd,255,255
./d6 type=block device=svr4,16383,262143
./d7 type=block device=svr3,127,255
./d8 type=block device=solaris,16383,262144
./d9 type=block device=osf1,4095,1048575
./da type=block device=hpux,255,16777215
"""


@seed("mtree.semantic__repeated-entries-contradict")
def mtree_semantic():
    return b"""#mtree
/set type=dir link=nowhere size=5
./same size=10 mode=0644
./same type=file size=20 mode=0600 uid=1
./same type=link link=./same size=30 uid=2
./same type=char device=native,1,2
./loop type=link link=loop
./short type=file md5digest=abcd sha256digest=00
/set type=file
rel type=dir
inner type=file size=3 link=target
..
..
..
outside type=file size=1
"""


@seed("mtree.malformed__illegal-keyword-values")
def mtree_malformed():
    return b"""#mtree
/set type=bogus mode=99z
./type type=unknown size=12q
./device type=char device=plan9,1,2
./device2 type=char device=linux,1
./device3 type=char device=native,1,2,3,4
./digest type=file md5digest=zz112233445566778899aabbccddeeff
./esc\\09\\8\\777\\q type=file mode=+x time=..5
./empty type= size= mode= link= time= device=
./noequal size type mode nosuchkeyword=1 =value
/unset nosuchkeyword type
./last type=file size=1
"""


@seed("mtree.truncated__inside-continued-digest")
def mtree_truncated():
    text = ("#mtree\n./whole type=file size=1 mode=0644\n"
            "./cut type=file size=7 \\\n    mode=0600 \\\n"
            "    sha512digest=%s\n" % digest("sha512"))
    return text.encode()[:-70]


@seed("mtree.oversized__huge-sizes-deep-directories")
def mtree_oversized():
    out = b"#mtree\n/set uid=0 gid=0\n"
    out += b"huge type=file size=9223372036854775807 nlink=4294967295\n"
    out += b"".join(b"d%d type=dir\n" % i for i in range(120))
    out += b"deep type=file size=99999999999999999999999 contents=./none\n"
    return out


# ----------------------------------------------------------------------- warc

def warc(kind, body=b"", uri=None, version=b"1.0", length=None, extra=(),
         date=b"2023-11-14T22:13:20Z"):
    lines = [b"WARC/" + version, b"WARC-Type: " + kind]
    if uri is not None:
        lines.append(b"WARC-Target-URI: " + uri)
    if date is not None:
        lines.append(b"WARC-Date: " + date)
    lines.append(b"WARC-Record-ID: "
                 b"<urn:uuid:00000000-0000-4000-8000-000000000001>")
    lines.extend(extra)
    lines.append(b"Content-Length: %d"
                 % (len(body) if length is None else length))
    return b"\r\n".join(lines) + b"\r\n\r\n" + body + b"\r\n\r\n"


HTTP = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
        b"Content-Length: 13\r\n\r\n<p>hello</p>\n")


@seed("warc.valid__record-types-and-last-modified")
def warc_valid():
    out = warc(b"warcinfo", b"software: seedgen/1.0\r\n"
               b"format: WARC File Format 1.0\r\n",
               extra=[b"Content-Type: application/warc-fields"])
    out += warc(b"request", b"GET /a/index.html HTTP/1.1\r\n\r\n",
                b"http://example.com/a/index.html")
    out += warc(b"response", HTTP, b"http://example.com/a/index.html",
                extra=[b"Content-Type: application/http; msgtype=response",
                       b"Last-Modified: 2020-02-29T12:30:45Z"])
    out += warc(b"metadata", b"via: none\r\n", b"http://example.com/a/")
    out += warc(b"resource", b"plain resource", b"file:///srv/data/r.txt")
    return out + warc(b"resource", b"listing", b"ftp://example.com/pub/")


def gzip_member(data, name):
    head = b"\x1f\x8b\x08" + bytes([2 | 4 | 8 | 16]) + le32(MTIME) + b"\0\x03"
    extra = b"sl" + le16(4) + le32(len(data))
    head += le16(len(extra)) + extra + name + b"\0" + b"one record\0"
    head += le16(zlib.crc32(head) & 0xFFFF)
    comp = zlib.compressobj(0, zlib.DEFLATED, -15)
    body = comp.compress(data) + comp.flush()
    return head + body + le32(zlib.crc32(data)) + le32(len(data))


@seed("warc.valid__version-0-18-gzip-member-per-record")
def warc_gzip():
    v = b"0.18"
    records = [
        warc(b"warcinfo", b"software: old\r\n", version=v),
        warc(b"resource", b"first", b"http://example.com/one", version=v),
        warc(b"conversion", b"skipped", b"http://example.com/two", version=v),
        warc(b"response", HTTP, b"https://example.com/x/y?q=1", version=v),
    ]
    return b"".join(gzip_member(r, b"r%d.warc" % i)
                    for i, r in enumerate(records))


@seed("warc.boundary__zero-length-and-date-limits")
def warc_boundary():
    out = warc(b"resource", b"", b"http://h/zero",
               date=b"1970-01-01T00:00:00Z")
    out += warc(b"resource", b"1", b"http://h/o",
                date=b"9999-12-31T23:59:59Z")
    out += warc(b"resource", b"leap", b"file://x",
                date=b"2016-12-31T23:59:60Z")
    out += warc(b"resource", b"no path", b"http://h", version=b"0.12")
    out += warc(b"resource", b"tiny", b"a://b",
                date=b"0000-01-01T00:00:00Z")
    return out + warc(b"resource", b"long", b"http://h/" + b"u" * 1024)


@seed("warc.semantic__duplicate-and-short-content-length")
def warc_semantic():
    out = warc(b"resource", b"0123456789", b"http://example.com/dup",
               extra=[b"Content-Length: 10",
                      b"Last-Modified: 2099-01-01T00:00:00Z",
                      b"WARC-Type: response"], length=4)
    # The announced length ends in the middle of the body.
    out += warc(b"resource", b"visible part|hidden part",
                b"http://example.com/short", length=12)
    return out + warc(b"resource", b"after", b"http://example.com/after")


@seed("warc.malformed__bad-uri-and-missing-date")
def warc_malformed():
    out = warc(b"resource", b"good", b"http://example.com/good")
    out += warc(b"resource", b"space", b"http://example.com/a b")
    out += warc(b"resource", b"scheme", b"no-scheme-here")
    out += warc(b"nonsense", b"unknown type", b"http://example.com/t")
    return out + warc(b"resource", b"no date", b"http://example.com/d",
                      date=None)


@seed("warc.truncated__inside-second-record-header")
def warc_truncated():
    out = warc(b"resource", b"complete", b"http://example.com/whole")
    cut = warc(b"response", HTTP, b"http://example.com/cut")
    return out + cut[:cut.index(b"Content-Length") + 9]


@seed("warc.oversized__content-length-int64-max")
def warc_oversized():
    return warc(b"resource", b"only a few bytes", b"http://example.com/big",
                length=2 ** 63 - 1)


# ------------------------------------------------------------------------ lha

def crc16(data):
    crc = 0
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0xA001 if crc & 1 else 0)
    return crc


def lzh_write_pt(bits, lens, count_bits, special):
    """Write a pre-tree or position tree as plain code lengths."""
    n = max(i for i, v in enumerate(lens) if v) + 1
    bits.put(n, count_bits)
    i = 0
    while i < n:
        v = lens[i]
        if v < 7:
            bits.put(v, 3)
        else:
            bits.put(7, 3)
            for _ in range(v - 7):
                bits.put(1, 1)
            bits.put(0, 1)
        i += 1
        if special and i == 3:
            skip = 0
            while skip < 3 and i < n and lens[i] == 0:
                skip += 1
                i += 1
            bits.put(skip, 2)


def lzh_tree(bits, used, size, count_bits, special):
    """Write a small tree and return its codes."""
    used = set(used)
    if len(used) <= 1:
        sym = next(iter(used), 0)
        bits.put(0, count_bits)
        bits.put(sym, count_bits)
        return {sym: (0, 0)}
    lens = complete_lengths(used, size)
    lzh_write_pt(bits, lens, count_bits, special)
    return canonical(lens)


def lzh_block(bits, tokens, wbits):
    lits = [t if isinstance(t, int) else t[0] - 3 + 256 for t in tokens]
    poss = [(t[1] - 1).bit_length() for t in tokens if not isinstance(t, int)]
    bits.put(len(tokens), 16)
    if len(set(lits)) == 1:
        bits.put(0, 5)
        bits.put(0, 5)
        bits.put(0, 9)
        bits.put(lits[0], 9)
        lcodes = {lits[0]: (0, 0)}
    else:
        lens = complete_lengths(lits, 510)
        n = max(lits) + 1
        ops = []
        i = 0
        while i < n:
            if lens[i]:
                ops.append((lens[i] + 2, 0, 0))
                i += 1
                continue
            run = 0
            while lens[i + run] == 0:
                run += 1
            i += run
            if run >= 20:
                ops.append((2, run - 20, 9))
            elif run == 19:
                ops += [(0, 0, 0), (1, 15, 4)]
            elif run >= 3:
                ops.append((1, run - 3, 4))
            else:
                ops += [(0, 0, 0)] * run
        pcodes = lzh_tree(bits, [o[0] for o in ops], 19, 5, True)
        bits.put(n, 9)
        for sym, value, width in ops:
            bits.put(*pcodes[sym])
            bits.put(value, width)
        lcodes = canonical(lens)
    ocodes = lzh_tree(bits, poss, wbits + 1, 4 if wbits == 13 else 5, False)
    for token, lit in zip(tokens, lits):
        bits.put(*lcodes[lit])
        if not isinstance(token, int):
            p = token[1] - 1
            width = p.bit_length()
            bits.put(*ocodes[width])
            if width > 1:
                bits.put(p - (1 << (width - 1)), width - 1)


def lzh(data, wbits, per_block=4000):
    bits = Bits()
    tokens = lz_tokens(data, 0, len(data), 256, (1 << wbits) - 1)
    for i in range(0, len(tokens), per_block):
        lzh_block(bits, tokens[i:i + per_block], wbits)
    return bits.tobytes()


DOS_DATE = (2023 - 1980) << 9 | 11 << 5 | 14
DOS_TIME = 22 << 11 | 13 << 5 | 10


def lha_fixed(method, comp, orig, when, level):
    return method + le32(comp) + le32(orig) + when + bytes([0x20, level])


def lha_chain(exts, width):
    """Return the first size field and the extension header bytes."""
    sizes = [len(d) + 1 + width for _, d in exts] + [0]
    blob = b""
    for i, (kind, data) in enumerate(exts):
        blob += bytes([kind]) + data + sizes[i + 1].to_bytes(width, "little")
    return sizes[0].to_bytes(width, "little"), blob


def lha0(method, comp, data, name, unix=True):
    body = lha_fixed(method, len(comp), len(data),
                     le16(DOS_TIME) + le16(DOS_DATE), 0)
    body += bytes([len(name)]) + name + le16(crc16(data))
    if unix:
        body += b"U\0" + le32(MTIME) + le16(0o100644) + le16(100) + le16(100)
    return bytes([len(body), sum(body) & 0xFF]) + body + comp


def lha1(method, comp, data, name, exts=()):
    first, blob = lha_chain(list(exts), 2)
    body = lha_fixed(method, len(comp) + len(blob), len(data),
                     le16(DOS_TIME) + le16(DOS_DATE), 1)
    body += bytes([len(name)]) + name + le16(crc16(data)) + b"U" + first
    return bytes([len(body), sum(body) & 0xFF]) + body + blob + comp


def lha23(level, method, comp, data, exts=(), crc=None, hcrc_xor=0,
          orig=None):
    width = 2 if level == 2 else 4
    first, blob = lha_chain([(0, b"\0\0")] + list(exts), width)
    body = lha_fixed(method, len(comp), len(data) if orig is None else orig,
                     le32(MTIME), level)
    body += le16(crc16(data) if crc is None else crc) + b"U"
    if level == 2:
        total = 2 + len(body) + 2 + len(blob)
        if total & 0xFF == 0:
            blob += b"\0"
            total += 1
        head = bytearray(le16(total) + body + first + blob)
        at = 27
    else:
        total = 2 + len(body) + 4 + 4 + len(blob)
        head = bytearray(le16(4) + body + le32(total) + first + blob)
        at = 33
    head[at:at + 2] = le16(crc16(head) ^ hcrc_xor)
    return bytes(head) + comp


def filetime(t):
    return struct.pack("<Q", (t + 11644473600) * 10000000)


@seed("lha.valid__level0-lh5-level1-lh6-directory")
def lha_valid_01():
    out = lha0(b"-lh5-", lzh(TEXT, 13), TEXT, b"level0.txt")
    out += lha1(b"-lhd-", b"", b"", b"",
                [(2, b"dir\xffsub\xff"), (0x50, le16(0o040755))])
    out += lha1(b"-lh6-", lzh(TEXT, 15, 60), TEXT, b"short.txt", [
        (1, b"a-longer-name.txt"), (2, b"dir\xffsub\xff"),
        (0x50, le16(0o100600)), (0x51, le16(20) + le16(501)),
        (0x54, le32(MTIME)),
    ])
    return out + b"\0"


@seed("lha.valid__level2-lh7-level3-64bit-size")
def lha_valid_23():
    out = lha23(2, b"-lh7-", lzh(TEXT, 16, 50), TEXT, [
        (1, b"level2.txt"), (2, b"win\xff"), (0x40, le16(0x21)),
        (0x41, filetime(MTIME) + filetime(MTIME + 1) + filetime(MTIME + 2)),
        (0x52, b"group"), (0x53, b"user"), (0x3F, b"comment"),
    ])
    single = b"a" * 700
    comp = lzh(single, 13)
    out += lha23(3, b"-lh5-", comp, single, [
        (0x46, le32(65001)), (1, "n\u00e4me.txt".encode()),
        (0x42, struct.pack("<QQ", len(comp), len(single))),
        (0x50, le16(0o100644)),
    ])
    out += lha23(2, b"-lh0-", b"stored", b"stored", [(1, b"stored.txt")])
    return out + b"\0"


@seed("lha.boundary__level0-maximum-header-and-empty-data")
def lha_boundary():
    # 221 name bytes and the Unix area give the largest header size, 255.
    out = lha0(b"-lz4-", b"x", b"x", b"n" * 221)
    out += lha0(b"-lh0-", b"", b"", b"z", unix=False)
    out += lha0(b"-lh5-", b"", b"", b"empty-lh5")
    run = b" " * 8192 + b"!"
    out += lha0(b"-lh5-", lzh(run, 13), run, b"window")
    out += lha1(b"-lh0-", b"1", b"1", b"", [(1, b"f"), (2, b"")])
    return out + b"\0"


@seed("lha.semantic__wrong-crcs-and-original-size")
def lha_semantic():
    comp = lzh(TEXT, 13)
    out = lha23(2, b"-lh5-", comp, TEXT, [(1, b"bad-crcs")],
                crc=crc16(TEXT) ^ 0x5555, hcrc_xor=0x1234)
    out += lha23(2, b"-lhd-", b"", b"",
                 [(1, b"file-in-dir"), (2, b"d\xff"),
                  (0x50, le16(0o100644))])
    out += lha23(2, b"-lh5-", comp, TEXT, [(1, b"size-too-large")],
                 orig=len(TEXT) + 500)
    return out + b"\0"


@seed("lha.malformed__unknown-method-overfull-huffman")
def lha_malformed():
    out = lha1(b"-lh1-", b"unsupported", b"unsupported", b"old-method")
    bits = Bits()
    bits.put(100, 16)
    bits.put(19, 5)
    for i in range(19):
        bits.put(1, 3)
        if i == 2:
            bits.put(0, 2)
    bits.put(300, 9)
    out += lha1(b"-lh5-", bits.tobytes() + b"\xa5" * 24, TEXT, b"overfull",
                [(0x41, b"short"), (0x77, b"unknown extension")])
    return out + b"\0"


@seed("lha.truncated__level3-lh6-second-block")
def lha_truncated():
    comp = lzh(TEXT, 15, 50)
    whole = lha23(3, b"-lh6-", comp, TEXT, [(1, b"cut.txt")])
    return whole[:-(len(comp) // 3)]


@seed("lha.oversized__level2-64bit-sizes")
def lha_oversized():
    huge = struct.pack("<QQ", 2 ** 62, 2 ** 63 - 1)
    return lha23(2, b"-lh0-", b"few bytes", b"few bytes",
                 [(1, b"huge.bin"), (0x42, huge)])


# ------------------------------------------------------------------------ cab

LZX_SLOTS = {15: 30, 16: 32, 17: 34, 18: 36, 19: 38, 20: 42, 21: 50}
LZX_EXTRA = [0, 0, 0, 0] + [min(i // 2 - 1, 17) for i in range(4, 50)]
LZX_BASE = [sum(1 << e for e in LZX_EXTRA[:i]) for i in range(50)]


class Lzx:
    VERBATIM, ALIGNED, STORED = 1, 2, 3

    def __init__(self, window, e8_size=None):
        self.window = window
        self.main = [0] * (256 + 8 * LZX_SLOTS[window])
        self.length = [0] * 249
        self.recent = [1, 1, 1]
        self.bits = Bits()
        if e8_size is None:
            self.bits.put(0, 1)
        else:
            self.bits.put(1, 1)
            self.bits.put(e8_size, 32)

    def write_lengths(self, old, new):
        ops = []
        i = 0
        while i < len(new):
            run = 1
            while i + run < len(new) and new[i + run] == new[i]:
                run += 1
            delta = (old[i] - new[i]) % 17
            if new[i] == 0 and run >= 20:
                run = min(run, 51)
                ops.append((18, run - 20, 5))
            elif new[i] == 0 and run >= 4:
                run = min(run, 19)
                ops.append((17, run - 4, 4))
            elif run >= 4:
                run = min(run, 5)
                ops += [(19, run - 4, 1), (delta, 0, 0)]
            else:
                run = 1
                ops.append((delta, 0, 0))
            i += run
        lens = complete_lengths([o[0] for o in ops], 20)
        for v in lens:
            self.bits.put(v, 4)
        codes = canonical(lens)
        for sym, value, width in ops:
            self.bits.put(*codes[sym])
            self.bits.put(value, width)

    def slot_for(self, dist):
        r = self.recent
        if dist in r:
            k = r.index(dist)
            r[0], r[k] = r[k], r[0]
            return k, 0
        self.recent = [dist, r[0], r[1]]
        formatted = dist + 2
        slot = 3
        while slot + 1 < 50 and LZX_BASE[slot + 1] <= formatted:
            slot += 1
        return slot, formatted - LZX_BASE[slot]

    def block(self, kind, data, start, end):
        bits = self.bits
        bits.put(kind, 3)
        bits.put(end - start, 24)
        if kind == self.STORED:
            bits.put(0, 16 - bits.count % 16)
            raw = struct.pack("<III", *self.recent) + data[start:end]
            for byte in swap_pairs(pad(raw, 2)):
                bits.put(byte, 8)
            return
        items = []
        for t in lz_tokens(data, start, end, 257, (1 << self.window) - 3):
            if isinstance(t, int):
                items.append((t, None, 0, 0))
                continue
            slot, footer = self.slot_for(t[1])
            header = min(t[0] - 2, 7)
            tail = t[0] - 9 if header == 7 else None
            items.append((256 + slot * 8 + header, tail, LZX_EXTRA[slot],
                          footer))
        acodes = {}
        if kind == self.ALIGNED:
            alens = complete_lengths([f & 7 for _, _, e, f in items if e >= 3],
                                     8)
            for v in alens:
                bits.put(v, 3)
            acodes = canonical(alens)
        main = complete_lengths([it[0] for it in items], len(self.main))
        length = complete_lengths(
            [it[1] for it in items if it[1] is not None], 249)
        self.write_lengths(self.main[:256], main[:256])
        self.write_lengths(self.main[256:], main[256:])
        self.write_lengths(self.length, length)
        self.main, self.length = main, length
        mcodes, lcodes = canonical(main), canonical(length)
        for sym, tail, extra, footer in items:
            bits.put(*mcodes[sym])
            if tail is not None:
                bits.put(*lcodes[tail])
            if kind == self.ALIGNED and extra >= 3:
                bits.put(footer >> 3, extra - 3)
                bits.put(*acodes[footer & 7])
            else:
                bits.put(footer, extra)

    def frame(self):
        self.bits.align(16)
        out = swap_pairs(self.bits.tobytes())
        self.bits = Bits()
        return out


def lzx_frames(data, window, kinds, e8_size=None):
    """Compress data, dividing every 32 KiB frame among the block kinds."""
    enc = Lzx(window, e8_size)
    out = []
    for base in range(0, len(data), 32768):
        size = min(32768, len(data) - base)
        edges = [base + size * i // len(kinds) for i in range(len(kinds) + 1)]
        for kind, a, b in zip(kinds, edges, edges[1:]):
            if b > a:
                enc.block(kind, data, a, b)
        out.append((enc.frame(), size))
    return out


def mszip_frames(data):
    out = []
    for base in range(0, len(data), 32768):
        chunk = data[base:base + 32768]
        if base:
            comp = zlib.compressobj(9, zlib.DEFLATED, -15,
                                    zdict=data[base - 32768:base])
        else:
            comp = zlib.compressobj(9, zlib.DEFLATED, -15)
        out.append((b"CK" + comp.compress(chunk) + comp.flush(), len(chunk)))
    return out


def cab_sum(data, value=0):
    whole = len(data) & ~3
    for (word,) in struct.iter_unpack("<I", data[:whole]):
        value ^= word
    return value ^ int.from_bytes(data[whole:], "big")


def cab(folders, files, flags=0, reserve=None, prev=None, next_=None,
        sum_xor=0, data_count=None):
    """folders: (type, [(data, size)]); files: (name, size, off, folder, attr)"""
    optional = b""
    rf = rd = 0
    if reserve:
        flags |= 4
        rh, rf, rd = reserve
        optional += struct.pack("<HBB", rh, rf, rd) + b"H" * rh
    if prev:
        flags |= 1
        optional += prev[0] + b"\0" + prev[1] + b"\0"
    if next_:
        flags |= 2
        optional += next_[0] + b"\0" + next_[1] + b"\0"
    file_blob = b""
    for name, size, off, folder, attr in files:
        file_blob += struct.pack("<IIHHHH", size, off, folder, DOS_DATE,
                                 DOS_TIME, attr) + name + b"\0"
    files_at = 36 + len(optional) + len(folders) * (8 + rf)
    data_at = files_at + len(file_blob)
    folder_blob = data_blob = b""
    for kind, blocks in folders:
        count = len(blocks) if data_count is None else data_count
        folder_blob += struct.pack("<IHH", data_at + len(data_blob), count,
                                   kind) + b"F" * rf
        for comp, size in blocks:
            sizes = struct.pack("<HH", len(comp), size) + b"D" * rd
            value = cab_sum(sizes, cab_sum(comp)) ^ sum_xor
            data_blob += le32(value) + sizes + comp
    total = data_at + len(data_blob)
    head = b"MSCF" + struct.pack("<IIIIIBBHHHHH", 0, total, 0, files_at, 0,
                                 3, 1, len(folders), len(files), flags,
                                 0x1234, 0)
    return head + optional + folder_blob + file_blob + data_blob


def lzx_type(window):
    return 3 | window << 8


@seed("cab.valid__stored-with-reserved-areas")
def cab_stored():
    one, two = b"first stored file\n", b"second\n"
    return cab([(0, [(one + two, len(one + two))]), (0, [(b"other", 5)])],
               [(b"one.txt", len(one), 0, 0, 0x20),
                (b"dir\\two.txt", len(two), len(one), 0, 0x21),
                (b"other.txt", 5, 0, 1, 0x20)],
               reserve=(20, 4, 8))


@seed("cab.valid__mszip-history-across-blocks")
def cab_mszip():
    data = (TEXT * 80)[:40000]
    return cab([(1, mszip_frames(data))],
               [(b"a.txt", 1000, 0, 0, 0x20),
                (b"crosses-block.txt", 39000, 1000, 0, 0x20)])


def x86_like():
    out = b""
    for i in range(60):
        out += b"\x55\x8b\xec\xe8" + struct.pack("<i", 4096 - i * 16)
        out += b"\x83\xc4" + bytes([i & 12]) + b"\x5d\xc3"
    return out


@seed("cab.valid__lzx-all-block-types-e8-translation")
def cab_lzx():
    data = x86_like() + TEXT * 2 + x86_like()
    frames = lzx_frames(
        data, 16, [Lzx.VERBATIM, Lzx.ALIGNED, Lzx.STORED, Lzx.VERBATIM],
        e8_size=len(data))
    return cab([(lzx_type(16), frames)],
               [(b"code.exe", 900, 0, 0, 0x60),
                (b"rest.bin", len(data) - 900, 900, 0, 0x20)])


@seed("cab.valid__mixed-folders-volume-names-utf8")
def cab_mixed():
    big = (TEXT * 80)[:36000]
    text = TEXT[:300]
    return cab(
        [(0, [(b"plain", 5)]), (1, mszip_frames(text)),
         (lzx_type(21), lzx_frames(big, 21, [Lzx.ALIGNED, Lzx.VERBATIM]))],
        [(b"plain.txt", 5, 0, 0, 0x01),
         ("\u00fc\\\u65e5\u672c.txt".encode(), 300, 0, 1, 0xA0),
         (b"window21.txt", len(big), 0, 2, 0x20)],
        prev=(b"disk0.cab", b"Disk 0"), next_=(b"disk2.cab", b"Disk 2"))


@seed("cab.boundary__mszip-full-block-plus-one-byte")
def cab_boundary_mszip():
    data = b"ab" * 16384 + b"!"
    return cab([(1, mszip_frames(data))],
               [(b"empty", 0, 0, 0, 0x20),
                (b"one", 1, 0, 0, 0x20),
                (b"to-block-end", 32767, 1, 0, 0x20),
                (b"last-byte", 1, 32768, 0, 0x20),
                (b"empty-at-end", 0, 32769, 0, 0x20)])


@seed("cab.boundary__lzx-smallest-window-longest-match")
def cab_boundary_lzx():
    data = b"\0" * 32768
    return cab([(lzx_type(15), lzx_frames(data, 15, [Lzx.VERBATIM]))],
               [(b"n" * 255, 32768, 0, 0, 0x20)], reserve=(0, 255, 255))


@seed("cab.semantic__bad-checksum-overlapping-files")
def cab_semantic():
    blocks = [(comp, size + 100) for comp, size in mszip_frames(TEXT)]
    return cab([(0, [(TEXT[:200], 200)]), (1, blocks)],
               [(b"all", 200, 0, 0, 0x20),
                (b"overlap", 100, 50, 0, 0x20),
                (b"size-conflict", len(TEXT) + 100, 0, 1, 0x20),
                (b"continued-without-previous", 10, 0, 0xFFFD, 0x20)],
               sum_xor=0x01020304)


@seed("cab.malformed__mszip-signature-missing")
def cab_malformed():
    comp, size = mszip_frames(TEXT)[0]
    return cab([(0, [(b"good", 4)]), (1, [(b"KC" + comp[2:], size)]),
                (lzx_type(25), [(b"\0" * 16, 16)])],
               [(b"good.txt", 4, 0, 0, 0x20),
                (b"bad-signature.txt", size, 0, 1, 0x20),
                (b"bad-window.txt", 16, 0, 2, 0x20)])


@seed("cab.truncated__inside-lzx-code-lengths")
def cab_truncated():
    frames = lzx_frames(TEXT, 17, [Lzx.ALIGNED])
    whole = cab([(lzx_type(17), frames)],
                [(b"cut.txt", len(TEXT), 0, 0, 0x20)])
    return whole[:len(whole) - len(frames[0][0]) + 30]


@seed("cab.oversized__largest-file-and-block-count")
def cab_oversized():
    frames = mszip_frames(b"\0" * 32768)
    return cab([(1, frames)], [(b"huge.bin", 0x7FFF8000, 0, 0, 0x20)],
               data_count=0xFFFF)


# ----------------------------------------------------------------------- main

def main():
    if len(sys.argv) != 2:
        print("usage: %s OUTPUT_DIRECTORY" % sys.argv[0], file=sys.stderr)
        return 2
    written = 0
    for name, func in SEEDS:
        try:
            data = bytes(func())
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