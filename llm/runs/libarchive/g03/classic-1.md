```python
#!/usr/bin/env python3
"""Generate deterministic libarchive fuzzing seeds into the directory argv[1]."""
import base64
import heapq
import os
import struct
import sys
import zlib

SEEDS = []


def seed(name):
    def deco(fn):
        SEEDS.append((name, fn))
        return fn
    return deco


TEXT = (b"The quick brown fox jumps over the lazy dog. "
        b"Pack my box with five dozen liquor jugs. "
        b"The quick brown dog naps; the lazy fox jumps again.\n") * 4
T0 = 1700000000


def le16(v):
    return struct.pack("<H", v & 0xFFFF)


def le32(v):
    return struct.pack("<I", v & 0xFFFFFFFF)


def pad(data, n):
    return data + b"\0" * (-len(data) % n)


# ------------------------------------------------------------ entropy coding

class Bits:
    """MSB-first bit accumulator."""

    def __init__(self):
        self.s = []
        self.n = 0

    def put(self, v, n):
        if n:
            self.s.append(format(v & ((1 << n) - 1), "0%db" % n))
            self.n += n

    def to_bytes(self, unit=8):
        s = "".join(self.s)
        s += "0" * (-len(s) % unit)
        return int(s, 2).to_bytes(len(s) // 8, "big") if s else b""

    def to_words(self):
        raw = bytearray(self.to_bytes(16))
        raw[0::2], raw[1::2] = raw[1::2], raw[0::2]
        return bytes(raw)


def huff(freq, min2=False):
    """Huffman code lengths for a frequency list."""
    lens = [0] * len(freq)
    used = [i for i, f in enumerate(freq) if f]
    if not used:
        return lens
    if len(used) == 1:
        lens[used[0]] = 1
        if min2:
            lens[1 if used[0] == 0 else 0] = 1
        return lens
    heap = [(freq[i], i, [i]) for i in used]
    heapq.heapify(heap)
    uid = len(freq)
    while len(heap) > 1:
        a = heapq.heappop(heap)
        b = heapq.heappop(heap)
        for s in a[2] + b[2]:
            lens[s] += 1
        heapq.heappush(heap, (a[0] + b[0], uid, a[2] + b[2]))
        uid += 1
    if max(lens) > 16:
        raise ValueError("Huffman code too long")
    return lens


def canon(lens):
    """Canonical codes: symbol -> (code, length)."""
    out = {}
    code = 0
    for n in range(1, 17):
        for s, l in enumerate(lens):
            if l == n:
                out[s] = (code, n)
                code += 1
        code <<= 1
    return out


def lz(buf, start, maxlen, maxdist):
    """Greedy LZ77: literals as int, matches as (length, distance)."""
    last = {}
    for j in range(start):
        last[buf[j:j + 3]] = j
    out = []
    i = start
    n = len(buf)
    while i < n:
        key = buf[i:i + 3]
        p = last.get(key)
        step = 1
        if len(key) == 3 and p is not None and i - p <= maxdist:
            l = 3
            while l < maxlen and i + l < n and buf[p + l] == buf[i + l]:
                l += 1
            out.append((l, i - p))
            step = l
        else:
            out.append(buf[i])
        for j in range(i, i + step):
            last[buf[j:j + 3]] = j
        i += step
    return out


# ---------------------------------------------------------------------- tar

USTAR = b"ustar\x0000"
GNU = b"ustar  \0"
V7 = b"\0" * 8
EOA = b"\0" * 1024


def octal(v, width):
    return b"%0*o\0" % (width - 1, v)


def b256(v, width):
    raw = bytearray((v & ((1 << (8 * width)) - 1)).to_bytes(width, "big"))
    raw[0] = 0xFF if v < 0 else raw[0] | 0x80
    return bytes(raw)


def th(name, size=0, typ=b"0", mode=0o644, link=b"", magic=USTAR,
       prefix=b"", major=0, minor=0, over=None, badsum=False):
    h = bytearray(512)

    def put(off, data):
        h[off:off + len(data)] = data

    put(0, name[:100])
    put(100, octal(mode, 8))
    put(108, octal(1000, 8))
    put(116, octal(1000, 8))
    put(124, octal(size, 12))
    put(136, octal(T0, 12))
    put(156, typ)
    put(157, link[:100])
    put(257, magic)
    if magic != V7:
        put(265, b"user")
        put(297, b"group")
        put(329, octal(major, 8))
        put(337, octal(minor, 8))
        put(345, prefix[:155])
    for off, data in (over or {}).items():
        put(off, data)
    put(148, b" " * 8)
    total = sum(h) + (77 if badsum else 0)
    put(148, b"%06o\0 " % total)
    assert len(h) == 512
    return bytes(h)


def tf(name, data=b"", **kw):
    return th(name, len(data), **kw) + pad(data, 512)


def px(key, value):
    if isinstance(value, str):
        value = value.encode("utf-8")
    body = b" " + key.encode() + b"=" + value + b"\n"
    n = len(body)
    while n != len(body) + len(str(n)):
        n = len(body) + len(str(n))
    return str(n).encode() + body


def pax(records, typ=b"x"):
    data = b"".join(px(k, v) for k, v in records)
    return tf(b"PaxHeaders/entry", data, typ=typ)


def sparse_old(entries, realsize, data, full_ext=False):
    """Old GNU sparse member, including extension blocks."""
    def ent(e):
        return octal(e[0], 12) + octal(e[1], 12)
    first, rest = entries[:4], entries[4:]
    over = {
        345: octal(T0, 12), 357: octal(T0, 12),
        386: b"".join(ent(e) for e in first),
        482: b"\x01" if rest else b"\0",
        483: octal(realsize, 12),
    }
    out = th(b"old-sparse.bin", len(data), typ=b"S", magic=GNU, over=over)
    while rest:
        now, rest = rest[:21], rest[21:]
        blk = b"".join(ent(e) for e in now).ljust(504, b"\0")
        out += (blk + (b"\x01" if rest else b"\0")).ljust(512, b"\0")
    return out + pad(data, 512)


@seed("tar.valid__pax-xattr-acl-times")
def _():
    out = pax([("comment", "global header"), ("SCHILY.dev", "42")], b"g")
    out += pax([
        ("path", "dir/" + "long-component/" * 9 + "f\u00fc\u4e2d.txt"),
        ("uname", "us\u00e9r"), ("gname", "gr\u00f6up"),
        ("uid", "3000000"), ("gid", "3000001"),
        ("mtime", "1700000000.123456789"), ("atime", "1700000001.5"),
        ("ctime", "-1.25"), ("LIBARCHIVE.creationtime", "1600000000.75"),
        ("SCHILY.ino", "123456789"), ("SCHILY.nlink", "2"),
        ("SCHILY.fflags", "nodump,uappnd"),
        ("SCHILY.acl.access",
         "user::rw-,user:bin:r--:1,group::r--,mask::r--,other::r--"),
        ("SCHILY.acl.default", "user::rwx,group::r-x,other::---"),
        ("SCHILY.xattr.user.plain", b"raw\x00value"),
        ("LIBARCHIVE.xattr.user.b%2564",
         base64.b64encode(b"encoded value").rstrip(b"=")),
        ("RHT.security.selinux", "system_u:object_r:etc_t:s0"),
    ])
    out += tf(b"short.txt", b"pax data\n")
    out += pax([("SCHILY.acl.ace",
                 "owner@:rwxp--aARWcCos:-------:allow,"
                 "user:bin:r-----a-R-c--s:fd-----:deny:1,"
                 "everyone@:r-----a-R-c--s:-------:allow")])
    out += tf(b"nfs4.txt", b"x")
    out += pax([("hdrcharset", "BINARY"), ("path", b"bin-\xff\xfe-name"),
                ("linkpath", "target/" * 20 + "end"),
                ("LIBARCHIVE.symlinktype", "dir")])
    out += th(b"sym", typ=b"2", link=b"target")
    return out + EOA


@seed("tar.valid__gnu-longname-oldsparse")
def _():
    longname = b"gnu/" + b"n" * 140 + b"/file\0"
    longlink = b"gnu/" + b"k" * 150 + b"\0"
    out = th(b"VolumeLabel", typ=b"V", magic=GNU)
    out += tf(b"././@LongLink", longlink, typ=b"K", magic=GNU)
    out += tf(b"././@LongLink", longname, typ=b"L", magic=GNU)
    out += th(longname[:100], typ=b"2", link=longlink[:100], magic=GNU)
    ents = [(i * 1024, 16) for i in range(7)]
    out += sparse_old(ents, 8192, bytes(range(112)))
    out += tf(b"dumpdir/", b"Yone\0Ntwo\0\0", typ=b"D", mode=0o755, magic=GNU)
    out += th(b"big-ids", 3, magic=GNU,
              over={108: b256(5000000, 8), 116: b256(6000000, 8),
                    124: b256(3, 12), 136: b256(-86400, 12)}) + pad(b"abc", 512)
    return out + EOA


@seed("tar.valid__pax-sparse-00-01-10")
def _():
    out = pax([("GNU.sparse.size", "4096"), ("GNU.sparse.numblocks", "2"),
               ("GNU.sparse.offset", "0"), ("GNU.sparse.numbytes", "5"),
               ("GNU.sparse.offset", "2048"), ("GNU.sparse.numbytes", "5")])
    out += tf(b"sparse00", b"helloworld")
    out += pax([("GNU.sparse.size", "4096"), ("GNU.sparse.numblocks", "2"),
                ("GNU.sparse.name", "real01"),
                ("GNU.sparse.map", "512,5,3000,5")])
    out += tf(b"GNUSparseFile.0/sparse01", b"helloworld")
    out += pax([("GNU.sparse.major", "1"), ("GNU.sparse.minor", "0"),
                ("GNU.sparse.name", "real10"),
                ("GNU.sparse.realsize", "9000")])
    body = pad(b"3\n0\n5\n4096\n5\n9000\n0\n", 512) + b"helloworld"
    out += tf(b"GNUSparseFile.0/sparse10", body)
    return out + EOA


@seed("tar.valid__types-mac-solaris-concat")
def _():
    finder = b"TEXTttxt" + b"\0" * 24
    apple = (struct.pack(">II16sH", 0x00051607, 0x00020000,
                         b"Mac OS X        ", 2)
             + struct.pack(">III", 9, 50, 32)
             + struct.pack(">III", 2, 82, 4) + finder + b"rsrc")
    first = tf(b"v7-file", b"old style", magic=V7, typ=b"\0")
    first += th(b"v7-dir/", magic=V7, typ=b"\0", mode=0o755)
    second = th(b"d/", typ=b"5", mode=0o755)
    second += tf(b"d/._mac", apple) + tf(b"d/mac", b"mac data")
    acl = b"1000004\0user::rwx,group::r-x,mask:r-x,other:r--\0"
    second += tf(b"acl", acl, typ=b"A") + tf(b"with-acl", b"solaris")
    second += th(b"hard", typ=b"1", link=b"d/mac")
    second += th(b"soft", typ=b"2", link=b"d/mac")
    second += th(b"chr", typ=b"3", major=1, minor=3)
    second += th(b"blk", typ=b"4", major=8, minor=1)
    second += th(b"fifo", typ=b"6")
    second += tf(b"contig", b"contiguous", typ=b"7", prefix=b"pre/fix")
    return first + EOA + second + EOA


@seed("tar.boundary__full-fields-and-block-sizes")
def _():
    out = tf(b"n" * 100, b"", prefix=b"p" * 155)
    out += tf(b"one", b"1", over={124: b"000000000001"})
    for n in (511, 512, 513):
        out += tf(b"size-%d" % n, b"z" * n)
    out += th(b"max-ids", over={100: b"07777777", 108: b"77777777",
                                116: b"77777777", 136: b"777777777777"})
    out += th(b"min-time", over={136: b256(-(1 << 63), 12)})
    out += th(b"max-time", over={136: b256((1 << 63) - 1, 12)})
    out += th(b"l", typ=b"2", link=b"t" * 100)
    return out + EOA


@seed("tar.boundary__sparse-map-exactly-full")
def _():
    # 4 entries in the header plus exactly 21 in one extension block, then 26.
    out = sparse_old([(i * 512, 1) for i in range(25)], 12289, b"s" * 25)
    out += sparse_old([(i * 512, 1) for i in range(26)], 12801, b"t" * 26)
    out += pax([("GNU.sparse.size", "1"), ("GNU.sparse.numblocks", "3"),
                ("GNU.sparse.map", "0,0,0,1,1,0")])
    out += tf(b"zero-length-runs", b"q")
    out += pax([("GNU.sparse.major", "1"), ("GNU.sparse.minor", "0"),
                ("GNU.sparse.realsize", "0")])
    out += tf(b"empty-map", pad(b"0\n", 512))
    return out + EOA


@seed("tar.semantic__contradictory-sizes-links")
def _():
    out = pax([("size", "3"), ("path", "pax-size-wins")])
    out += tf(b"ustar-size", b"0123456789")
    out += tf(b"hardlink-with-body", b"body of link", typ=b"1",
              link=b"pax-size-wins")
    out += tf(b"dir-with-body/", b"directory data", typ=b"5")
    out += pax([("GNU.sparse.size", "20"), ("GNU.sparse.numblocks", "9"),
                ("GNU.sparse.map", "100,8,50,8")])
    out += tf(b"backward-map", b"abcdefghijklmnop")
    out += tf(b"bad-checksum", b"still here", badsum=True)
    return out + EOA


@seed("tar.malformed__pax-records-and-numbers")
def _():
    out = tf(b"good", b"ok")
    recs = (px("mtime", "12.x9") + px("LIBARCHIVE.xattr.user.a", "@@!!")
            + px("SCHILY.acl.access", "user:rwx,,bogus::::q")
            + px("GNU.sparse.map", "1,,2,a") + px("path", b"\xc3\x28bad")
            + b"11 novalue\n" + b"9 a=b\nXXX" + b"0 z=1\n")
    out += tf(b"PaxHeaders/bad", recs, typ=b"x")
    out += tf(b"after-bad-pax", b"data")
    out += th(b"bad-octal", over={100: b"9z8 \0\0\0\0", 108: b"-1     \0",
                                  136: b"  12 34 56\0\0"})
    out += th(b"odd-type", typ=b"~", magic=b"ustar\0  ")
    return out + EOA


@seed("tar.truncated__gnu-sparse-extension")
def _():
    longname = b"trunc/" + b"a" * 120 + b"\0"
    out = tf(b"././@LongLink", longname, typ=b"L", magic=GNU)
    whole = sparse_old([(i * 1024, 8) for i in range(12)], 12288, b"d" * 96)
    return out + whole[:512 + 24 * 3 + 7]


@seed("tar.oversized__sparse10-entry-count")
def _():
    out = pax([("GNU.sparse.major", "1"), ("GNU.sparse.minor", "0"),
               ("GNU.sparse.name", "huge"),
               ("GNU.sparse.realsize", str(1 << 40)),
               ("size", str(1 << 33))])
    body = b"999999\n" + b"".join(b"%d\n1\n" % (i * 16) for i in range(60))
    return out + th(b"GNUSparseFile.0/huge", 0o77777777) + pad(body, 512)


# --------------------------------------------------------------------- cpio

def newc(name, data=b"", mode=0o100644, ino=1, nlink=1, magic=b"070701",
         check=0, size=None, namesize=None, rdev=(0, 0)):
    nm = name + b"\0"
    vals = (ino, mode, 1000, 1000, nlink, T0,
            len(data) if size is None else size, 8, 1, rdev[0], rdev[1],
            len(nm) if namesize is None else namesize, check)
    h = magic + b"".join(b"%08X" % v for v in vals)
    return pad(h + nm, 4) + pad(data, 4)


def odc(name, data=b"", mode=0o100644, ino=1, nlink=1):
    nm = name + b"\0"
    h = b"070707" + b"".join(
        b"%06o" % v for v in (8, ino, mode, 1000, 1000, nlink, 0))
    return h + b"%011o%06o%011o" % (T0, len(nm), len(data)) + nm + data


def binc(name, data=b"", mode=0o100644, ino=1, end="<", nm=None):
    nm = name + b"\0" if nm is None else nm
    h = struct.pack(end + "13H", 0o070707, 8, ino, mode, 1000, 1000, 1, 0,
                    T0 >> 16, T0 & 0xFFFF, len(nm),
                    len(data) >> 16, len(data) & 0xFFFF)
    return h + pad(nm, 2) + pad(data, 2)


def gz(data, level=0, extras=False):
    flags = 0x1E if extras else 0
    h = b"\x1f\x8b\x08" + bytes([flags]) + le32(T0) + b"\0\x03"
    if extras:
        h += le16(8) + b"AB" + le16(4) + b"xtra" + b"payload\0comment\0"
        h += le16(zlib.crc32(h))
    c = zlib.compressobj(level, zlib.DEFLATED, -15)
    return (h + c.compress(data) + c.flush()
            + le32(zlib.crc32(data)) + le32(len(data)))


@seed("cpio.valid__newc-hardlinks-symlink-device")
def _():
    return pad(
        newc(b"dir", mode=0o040755, ino=2, nlink=2)
        + newc(b"dir/a", ino=3, nlink=2)
        + newc(b"dir/b", b"shared contents", ino=3, nlink=2)
        + newc(b"link", b"dir/a", mode=0o120777, ino=4)
        + newc(b"null", mode=0o020666, ino=5, rdev=(1, 3))
        + newc(b"TRAILER!!!", mode=0, ino=0), 512)


@seed("cpio.valid__rpm-gzip-odc")
def _():
    lead = struct.pack(">4sBBHH66sHH16s", b"\xed\xab\xee\xdb", 3, 0, 0, 1,
                       b"pkg-1.0-1", 1, 5, b"")

    def section(tag, value):
        return (b"\x8e\xad\xe8\x01\0\0\0\0" + struct.pack(">II", 1, len(value))
                + struct.pack(">IIII", tag, 6, 0, 1) + value)

    payload = (odc(b"./usr", mode=0o040755, ino=1)
               + odc(b"./usr/file", b"odc contents\n", ino=2)
               + odc(b"./usr/sym", b"file", mode=0o120777, ino=3)
               + odc(b"TRAILER!!!", mode=0, ino=0))
    return (lead + pad(section(1000, b"sig\0\0"), 8)
            + section(1000, b"name\0") + gz(payload, 0, True))


@seed("cpio.boundary__old-binary-le-odd-even")
def _():
    return (binc(b"e", b"") + binc(b"od", b"1", ino=2)
            + binc(b"", b"22", ino=3) + binc(b"n" * 254, b"333", ino=65535)
            + binc(b"m" * 255, b"", ino=0)
            + binc(b"lnk", b"t", mode=0o120777, ino=4)
            + binc(b"TRAILER!!!", mode=0, ino=0))


@seed("cpio.semantic__crc-mismatch-link-conflict")
def _():
    d = b"checksummed data"
    m = b"070702"
    return (newc(b"good", d, magic=m, check=sum(d), ino=1)
            + newc(b"bad", d, magic=m, check=sum(d) + 1, ino=2)
            + newc(b"h1", b"first", magic=m, check=5, ino=3, nlink=3)
            + newc(b"h2", b"different size", magic=m, ino=3, nlink=3)
            + newc(b"dir-data", b"abc", mode=0o040755, magic=m, ino=4)
            + newc(b"empty-link", mode=0o120777, magic=m, ino=5)
            + newc(b"TRAILER!!!", magic=m, mode=0, ino=0))


@seed("cpio.malformed__newc-garbage-resync")
def _():
    broken = bytearray(newc(b"broken", b"data", ino=2))
    broken[20:24] = b"zz!?"
    return (newc(b"first", b"fine") + b"07070garbage0707"
            + newc(b"resync", b"found", ino=3) + bytes(broken)
            + newc(b"last", b"end", ino=4)
            + newc(b"TRAILER!!!", mode=0, ino=0))


@seed("cpio.truncated__old-binary-be-header")
def _():
    out = binc(b"big-endian", b"some data", end=">")
    return out + binc(b"second-file", b"never seen", ino=2, end=">")[:31]


@seed("cpio.oversized__afio-large-size")
def _():
    def afio(name, data, size):
        nm = name + b"\0"
        h = b"070727%08x%016xm%06o%08x%08x%08x%08x%016xn%04x%04x%04xs%016x:" % (
            8, 77, 0o100644, 1000, 1000, 1, 0, T0, len(nm), 0, 0, size)
        assert len(h) == 116
        return h + nm + data
    return (afio(b"small", b"tiny", 4)
            + afio(b"huge", b"only a little data", (1 << 62)))


# ----------------------------------------------------------------------- ar

def arh(name, size, mode=0o100644, fmag=b"`\n", date=b"1700000000"):
    h = (name.ljust(16) + date.ljust(12) + b"1000".ljust(6)
         + b"1000".ljust(6) + (b"%o" % mode).ljust(8)
         + (b"%d" % size).ljust(10) + fmag)
    assert len(h) == 60
    return h


def arm(name, data, **kw):
    return arh(name, len(data), **kw) + data + (b"\n" if len(data) & 1 else b"")


AR = b"!<arch>\n"


@seed("ar.valid__gnu-symtab-longnames")
def _():
    names = b"a-very-long-member-name.o/\nanother-long-member-name.o/\n"
    sym = struct.pack(">II", 1, 68) + b"main\0"
    return (AR + arm(b"/", sym) + arm(b"//", names) + arm(b"/0", b"object 1")
            + arm(b"/27", b"object two") + arm(b"short.o/", b"odd"))


@seed("ar.boundary__bsd-name-fills-member")
def _():
    return (AR + arm(b"#1/12", b"all-the-name")
            + arm(b"#1/1", b"xy") + arm(b"#1/20", b"padded-name\0\0\0\0\0\0\0\0\0D")
            + arm(b"sixteen-chars-ab", b"") + arm(b"one", b"1")
            + arm(b"__.SYMDEF", struct.pack("<II", 0, 0)))


@seed("ar.semantic__name-offset-and-length-conflict")
def _():
    return (AR + arm(b"//", b"first-long-filename.o/\nsecond/\n")
            + arm(b"/5", b"offset inside a name")
            + arm(b"/SYM64/", struct.pack(">QQ", 1, 9999) + b"f\0")
            + arm(b"/9999", b"offset past table")
            + arm(b"#1/50", b"shorter than name"))


@seed("ar.malformed__bad-terminator-and-names")
def _():
    return (AR + arm(b"ok.o/", b"fine")
            + arm(b"neg/", b"12", date=b"-17x")
            + arm(b"//", b"no-terminator-in-table")
            + arm(b"/0", b"zz") + arm(b"bad.o/", b"data", fmag=b"'\r"))


@seed("ar.truncated__bsd-long-name")
def _():
    out = AR + arm(b"plain.o", b"contents")
    return out + arm(b"#1/32", b"truncated-bsd-member-name.object" + TEXT)[:75]


@seed("ar.oversized__gnu-string-table")
def _():
    return (AR + arm(b"first.o/", b"data") + arh(b"//", 999999999)
            + b"only-one-name.o/\n")


# -------------------------------------------------------------------- mtree

@seed("mtree.valid__set-unset-nested-digests")
def _():
    return (
        b"#mtree v2.0\n# comment line\n\n"
        b"/set type=file uid=0 gid=0 uname=root gname=wheel mode=0644 nlink=1\n"
        b".  type=dir mode=0755 time=1700000000.0\n"
        b"    file\\040one size=12 time=1700000000.123456789 \\\n"
        b"        md5=d41d8cd98f00b204e9800998ecf8427e \\\n"
        b"        sha1=da39a3ee5e6b4b0d3255bfef95601890afd80709\n"
        b"    sub type=dir mode=u=rwx,go=rx\n"
        b"        link type=link link=../file\\040one\n"
        b"        pipe type=fifo flags=uchg,nodump\n"
        b"        sock type=socket\n"
        b"        sum cksum=4294967295 sha256digest=" + b"ab" * 32 + b"\n"
        b"    ..\n"
        b"/unset uid gid uname\n"
        b"    tail inode=7 optional rmd160=" + b"0f" * 20 + b"\n"
        b"..\n")


@seed("mtree.valid__path-last-devices")
def _():
    return (
        b"type=dir mode=0755 uid=0 gid=0 ./dev\n"
        b"type=char mode=0666 device=netbsd,1,3 ./dev/null\n"
        b"type=block mode=0640 device=linux,8,1 ./dev/sda1\n"
        b"type=char mode=0600 device=freebsd,4,5 resdevice=native,1,2 ./dev/t\n"
        b"type=char mode=0600 device=bsdos,1,2,3 ./dev/u\n"
        b"type=char mode=0600 device=0x0103 ./dev/v\n"
        b"type=file mode=0644 size=5 sha512=" + b"9c" * 64 + b" ./dev/file\n"
        b"type=file mode=0644 size=5 sha384=" + b"1d" * 48 + b" ./dev/g\n")


@seed("mtree.boundary__numeric-limits")
def _():
    return (
        b"#mtree\n"
        b"./zero type=file size=0 mode=0 uid=0 time=0.0\n"
        b"./one type=file size=1 mode=01 time=1.1\n"
        b"./max type=file size=9223372036854775807 mode=07777 "
        b"uid=4294967295 gid=2147483647 time=9223372036854775807.999999999\n"
        b"./over type=file size=9223372036854775808 mode=010000 "
        b"uid=18446744073709551616 time=1.1000000000\n"
        b"./min type=file size=-9223372036854775808 "
        b"time=-9223372036854775809.0\n"
        b"./hex type=file size=0x7fffffffffffffff inode=0777\n"
        b"./dev type=char device=netbsd,4095,1048575\n"
        b"./dev2 type=char device=netbsd,4096,1048576\n")


@seed("mtree.semantic__duplicate-conflicting-entries")
def _():
    return (
        b"#mtree\n"
        b"./a type=file size=10 mode=0644\n"
        b"./a type=file size=20 uid=5 mode=0600\n"
        b"./a type=dir mode=0755\n"
        b"./b type=link size=99 device=netbsd,1,2\n"
        b"./c type=file link=elsewhere nochange optional\n"
        b"d type=dir\n"
        b"    ../escape type=file\n"
        b"..\n..\n..\n"
        b"after type=file contents=./no-such-file-for-seed size=3\n")


@seed("mtree.malformed__keywords-escapes-digests")
def _():
    return (
        b"#mtree\n"
        b"./good type=file mode=0644\n"
        b"./esc\\9\\x\\04\\\\\\s\\#\\M-a type=file\n"
        b"./dig type=file md5=abc sha1=zz" + b"00" * 19 + b" sha256=\n"
        b"./key type=banana mode=rwx uid=abc time=. unknown=1 =5 size\n"
        b"./dev type=char device=plan9,1,2 resdevice=netbsd,1\n"
        b"./dev2 type=block device=native,1,2,3,4,5\n"
        b"\ttype=file\n"
        b"/set\n/unset all nothing\n"
        b"./more type=file\n"
        b"/include other\n")


@seed("mtree.truncated__continued-digest")
def _():
    return (b"#mtree\n/set type=file mode=0644\n./whole size=4\n"
            b"./cut size=10 \\\n   sha256=0123456789abcdef \\\n   md5=0123456")


@seed("mtree.oversized__deep-tree-huge-sizes")
def _():
    out = [b"#mtree\n/set type=dir mode=0755\n"]
    out += [b"d%d\n" % i for i in range(150)]
    out.append(b"leaf type=file size=9000000000000000000 nlink=4294967295\n")
    out.append(b"wide type=file size=1099511627776 flags="
               + b",".join([b"nodump"] * 120) + b"\n")
    return b"".join(out)


# --------------------------------------------------------------------- warc

def warc(typ, body=b"", uri=None, ver=b"1.0", length=None, extra=(),
         date=b"2023-11-14T22:13:20Z", n=1):
    h = [b"WARC/" + ver, b"WARC-Type: " + typ,
         b"WARC-Record-ID: <urn:uuid:00000000-0000-4000-8000-%012d>" % n]
    if date is not None:
        h.append(b"WARC-Date: " + date)
    if uri is not None:
        h.append(b"WARC-Target-URI: " + uri)
    h.extend(extra)
    if length is not False:
        h.append(b"Content-Length: %d"
                 % (len(body) if length is None else length))
    return b"\r\n".join(h) + b"\r\n\r\n" + body + b"\r\n\r\n"


HTTP = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
        b"Content-Length: 12\r\n\r\n<p>hello</p>")


@seed("warc.valid__all-common-record-types")
def _():
    return (
        warc(b"warcinfo", b"software: seedgen\r\nformat: WARC File Format 1.0\r\n",
             extra=[b"WARC-Filename: seed.warc"])
        + warc(b"request", b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
               b"http://example.com/index.html", n=2)
        + warc(b"response", HTTP, b"http://example.com/index.html", n=3,
               extra=[b"Content-Type: application/http; msgtype=response"])
        + warc(b"metadata", b"via: none\r\n", b"http://example.com/", n=4)
        + warc(b"resource", b"resource body", b"https://example.com/a/b.txt",
               n=5))


@seed("warc.valid__gzip-members-old-version")
def _():
    recs = [
        warc(b"resource", b"local file", b"file:///var/www/page.html",
             ver=b"0.18",
             extra=[b"Last-Modified: 2020-02-29T12:34:56Z"]),
        warc(b"revisit", b"", b"http://example.com/same", ver=b"0.18", n=2,
             extra=[b"WARC-Profile: http://netpreserve.org/warc/0.18/"
                    b"revisit/identical-payload-digest"]),
        warc(b"conversion", b"converted", b"ftp://example.com/c.txt",
             ver=b"0.18", n=3),
        warc(b"response", HTTP, b"ftp://example.com/pub/d.txt",
             ver=b"0.18", n=4),
    ]
    return b"".join(gz(r) for r in recs)


@seed("warc.boundary__lengths-versions-dates")
def _():
    return (
        warc(b"resource", b"", b"http://h/zero", ver=b"0.12",
             date=b"1970-01-01T00:00:00Z")
        + warc(b"resource", b"1", b"http://h/one", ver=b"1.0", n=2,
               date=b"9999-12-31T23:59:60Z")
        + warc(b"resource", b"dir", b"http://h/", n=3)
        + warc(b"resource", b"min", b"a://b", n=4)
        + warc(b"resource", b"long", b"http://h/" + b"u" * 600, n=5,
               date=b"2000-02-29T00:00:00Z")
        + warc(b"resource", b"new", b"http://h/v11", ver=b"1.1", n=6))


@seed("warc.semantic__duplicate-and-short-length")
def _():
    return (
        warc(b"resource", b"0123456789", b"http://example.com/dup",
             extra=[b"Content-Length: 10", b"WARC-Type: request",
                    b"Last-Modified: 2099-01-01T00:00:00Z"], length=4)
        + warc(b"response", b"not http at all",
               b"http://example.com/dup", n=2, date=b"2023-02-31T25:61:61Z")
        + warc(b"resource", b"longer than announced",
               b"http://example.com/short", n=3, length=6)
        + warc(b"resource", b"lost", b"http://example.com/lost", n=4))


@seed("warc.malformed__uri-type-and-missing-fields")
def _():
    return (
        warc(b"resource", b"no uri")
        + warc(b"resource", b"bad uri", b"no-scheme here\x01", n=2)
        + warc(b"nonsense", b"unknown type", b"http://example.com/x", n=3)
        + warc(b"resource", b"good", b"http://example.com/good", n=4)
        + warc(b"resource", b"no date or length", b"http://example.com/y",
               n=5, date=None, length=False))


@seed("warc.truncated__second-header")
def _():
    first = warc(b"resource", b"complete", b"http://example.com/1")
    second = warc(b"response", HTTP, b"http://example.com/2", n=2)
    return first + second[:second.index(b"Content-Length") + 9]


@seed("warc.oversized__content-length-max")
def _():
    return (warc(b"resource", b"small", b"http://example.com/s")
            + warc(b"response", HTTP, b"http://example.com/huge", n=2,
                   length=(1 << 63) - 1))


# ---------------------------------------------------------------------- lha

def crc16(data):
    c = 0
    for x in data:
        c ^= x
        for _i in range(8):
            c = (c >> 1) ^ (0xA001 if c & 1 else 0)
    return c


def coder(freq):
    """Lengths and codes; a lone symbol costs zero bits, as LHA requires."""
    lens = huff(freq)
    used = [i for i, l in enumerate(lens) if l]
    if len(used) <= 1:
        return lens, {s: (0, 0) for s in used}, used
    return lens, canon(lens), used


def put_pt(b, lens, used, nbit, special):
    if len(used) <= 1:
        b.put(0, nbit)
        b.put(used[0] if used else 0, nbit)
        return
    n = used[-1] + 1
    b.put(n, nbit)
    i = 0
    while i < n:
        k = lens[i]
        if k <= 6:
            b.put(k, 3)
        else:
            b.put((1 << (k - 3)) - 2, k - 3)
        i += 1
        if i == special:
            while i < 6 and lens[i] == 0:
                i += 1
            b.put(i - 3, 2)


def lzh(data, method=5):
    """Compress as one -lh5-, -lh6- or -lh7- block."""
    np, pbit, dist = {5: (14, 4, 8192), 6: (16, 5, 32768),
                      7: (17, 5, 65536)}[method]
    toks = lz(data, 0, 256, dist)
    cf = [0] * 510
    pf = [0] * np
    for t in toks:
        if isinstance(t, int):
            cf[t] += 1
        else:
            cf[t[0] + 253] += 1
            pf[(t[1] - 1).bit_length()] += 1
    cl, cc, cu = coder(cf)
    pl, pc, pu = coder(pf)
    b = Bits()
    b.put(len(toks), 16)
    if len(cu) <= 1:
        b.put(0, 5)
        b.put(0, 5)
        b.put(0, 9)
        b.put(cu[0] if cu else 0, 9)
    else:
        n = cu[-1] + 1
        seq = []
        i = 0
        while i < n:
            if cl[i]:
                seq.append((cl[i] + 2, 0, 0))
                i += 1
                continue
            run = 0
            while cl[i + run] == 0:
                run += 1
            i += run
            if run <= 2:
                seq += [(0, 0, 0)] * run
            elif run <= 18:
                seq.append((1, run - 3, 4))
            elif run == 19:
                seq += [(0, 0, 0), (1, 15, 4)]
            else:
                seq.append((2, run - 20, 9))
        tf_ = [0] * 19
        for s in seq:
            tf_[s[0]] += 1
        tl, tc, tu = coder(tf_)
        put_pt(b, tl, tu, 5, 3)
        b.put(n, 9)
        for s, v, nb in seq:
            b.put(*tc[s])
            b.put(v, nb)
    put_pt(b, pl, pu, pbit, -1)
    for t in toks:
        if isinstance(t, int):
            b.put(*cc[t])
        else:
            b.put(*cc[t[0] + 253])
            p = t[1] - 1
            s = p.bit_length()
            b.put(*pc[s])
            if s > 1:
                b.put(p - (1 << (s - 1)), s - 1)
    return b.to_bytes()


DOSTIME = le16((22 << 11) | (13 << 5) | 10) + le16((43 << 9) | (11 << 5) | 14)


def chain(exts, w):
    """Extended header chain with w-byte size fields."""
    fmt = "<H" if w == 2 else "<I"
    sizes = [1 + len(d) + w for _t, d in exts] + [0]
    out = struct.pack(fmt, sizes[0])
    for i, (t, d) in enumerate(exts):
        out += bytes([t]) + d + struct.pack(fmt, sizes[i + 1])
    return out


def lha0(name, data, orig, method=b"-lh0-", unix=True, crc=None):
    crc = crc16(orig) if crc is None else crc
    h = (method + le32(len(data)) + le32(len(orig)) + DOSTIME + b"\x20\0"
         + bytes([len(name)]) + name + le16(crc))
    if unix:
        h += b"U\0" + le32(T0) + le16(0o100644) + le16(1000) + le16(1000)
    return bytes([len(h), sum(h) & 0xFF]) + h + data


def lha1(name, data, orig, method=b"-lh0-", exts=(), rawchain=None):
    ch = chain(list(exts), 2) if rawchain is None else rawchain
    h = (method + le32(len(data) + len(ch) - 2) + le32(len(orig)) + DOSTIME
         + b"\x20\x01" + bytes([len(name)]) + name + le16(crc16(orig)) + b"U"
         + ch[:2])
    return bytes([len(h), sum(h) & 0xFF]) + h + ch[2:] + data


def lha23(level, data, orig, method=b"-lh0-", exts=(), crc=None, hcrc=None,
          comp=None, origsize=None):
    """Level 2 or 3 member with a header CRC in the first extension."""
    w = 2 if level == 2 else 4
    ch = chain([(0, b"\0\0")] + list(exts), w)
    total = 24 + len(ch) + (4 if level == 3 else 0)
    tail = b""
    if level == 2 and total & 0xFF == 0:
        tail = b"\0"
        total += 1
    h = bytearray(le16(total if level == 2 else 4) + method
                  + le32(len(data) if comp is None else comp)
                  + le32(len(orig) if origsize is None else origsize)
                  + le32(T0) + b"\x20" + bytes([level])
                  + le16(crc16(orig) if crc is None else crc) + b"U")
    if level == 3:
        h += le32(total)
    pos = len(h) + w + 1
    h += ch + tail
    h[pos:pos + 2] = le16(crc16(bytes(h)) if hcrc is None else hcrc)
    return bytes(h) + data


def wintime(t):
    return struct.pack("<Q", (t + 11644473600) * 10000000)


@seed("lha.valid__level0-level1-lh5")
def _():
    return (lha0(b"level0.txt", lzh(TEXT, 5), TEXT, b"-lh5-")
            + lha0(b"dos\\stored.txt", b"stored", b"stored", b"-lz4-", False)
            + lha1(b"level1.txt", lzh(TEXT[:200], 5), TEXT[:200], b"-lh5-",
                   [(0x02, b"sub\xffdir\xff"), (0x50, le16(0o100600)),
                    (0x51, le16(100) + le16(1000)), (0x54, le32(T0))])
            + b"\0")


@seed("lha.valid__level2-lh7-extensions")
def _():
    body = TEXT + bytes(range(256)) + TEXT
    out = lha23(2, b"", b"", b"-lhd-",
                [(0x02, b"top\xffnested\xff"), (0x50, le16(0o040755))])
    out += lha23(2, lzh(body, 7), body, b"-lh7-", [
        (0x01, b"seven.bin"), (0x02, b"top\xff"), (0x40, le16(0x21)),
        (0x41, wintime(T0 - 9) + wintime(T0) + wintime(T0 + 9)),
        (0x46, le32(65001)), (0x50, le16(0o100640)),
        (0x51, le16(20) + le16(501)), (0x52, b"group"), (0x53, b"user"),
        (0x3F, b"comment")])
    out += lha23(2, b"", b"", b"-lhd-",
                 [(0x01, b"link|top\xffseven.bin"), (0x50, le16(0o120777))])
    return out + b"\0"


@seed("lha.boundary__name-lengths-empty-files")
def _():
    return (lha0(b"m" * 221, b"", b"", unix=False)
            + lha0(b"x", b"1", b"1")
            + lha1(b"", b"", b"", exts=[(0x01, b"from-extension")])
            + lha1(b"k" * 230, b"2", b"2")
            + lha1(b"run", lzh(b"a" * 257, 5), b"a" * 257, b"-lh5-")
            + lha1(b"single", lzh(b"b", 6), b"b", b"-lh6-")
            + b"\0")


@seed("lha.semantic__bad-crcs-conflicting-sizes")
def _():
    out = lha23(2, lzh(TEXT, 5), TEXT, b"-lh5-", [(0x01, b"crc.txt")],
                crc=0x1234, hcrc=0xBEEF)
    out += lha23(2, b"12345678", b"12345678", b"-lh0-",
                 [(0x01, b"size64.txt"), (0x42, struct.pack("<QQ", 8, 3))],
                 origsize=100)
    out += lha23(2, lzh(TEXT, 5), TEXT, b"-lh5-", [(0x01, b"longer.txt")],
                 origsize=len(TEXT) + 50)
    out += lha23(2, b"dirdata", b"dirdata", b"-lhd-",
                 [(0x01, b"file-name"), (0x50, le16(0o100644))])
    return out + b"\0"


@seed("lha.malformed__huffman-table-and-extension")
def _():
    b = Bits()
    b.put(5, 16)
    b.put(31, 5)
    b.put(0x5A5A5A5A, 32)
    c = Bits()
    c.put(9, 16)
    c.put(4, 5)
    c.put(0b001001001, 9)   # over-subscribed code lengths
    c.put(0, 2)
    c.put(0b001, 3)
    c.put(0x123456789A, 40)
    return (lha0(b"bad-count", b.to_bytes(), TEXT[:40], b"-lh5-")
            + lha0(b"bad-tree", c.to_bytes(), TEXT[:40], b"-lh5-")
            + lha0(b"bad-method", b"????", b"????", b"-lh9-")
            + lha1(b"bad-ext", b"data", b"data",
                   rawchain=le16(5) + b"\x50\xa4" + le16(1) + b"\0\0")
            + b"\0")


@seed("lha.truncated__level3-lh6-data")
def _():
    body = TEXT + TEXT[::-1]
    out = lha23(3, b"ok", b"ok", b"-lh0-", [(0x01, b"level3-stored")])
    comp = lzh(body, 6)
    full = lha23(3, comp, body, b"-lh6-",
                 [(0x01, b"level3.txt"), (0x02, b"dir\xff"),
                  (0x50, le16(0o100644))])
    return out + full[:-(len(comp) // 2)]


@seed("lha.oversized__size64-extension")
def _():
    return lha23(2, lzh(TEXT, 7), TEXT, b"-lh7-",
                 [(0x01, b"huge.bin"),
                  (0x42, struct.pack("<QQ", 1 << 40, 1 << 42))],
                 comp=0xFFFFFFFF, origsize=0xFFFFFFFF)


# ---------------------------------------------------------------------- cab

def cabsum(data, s=0):
    n = len(data) & ~3
    for (v,) in struct.iter_unpack("<I", data[:n]):
        s ^= v
    return s ^ int.from_bytes(data[n:], "big")


def cab(folders, files, flags=0, reserve=None, prev=(), nxt=(), badsum=False,
        ndata=None, cbcab=None, nfiles=None):
    """folders: (type, [(payload, uncompressed size)]);
    files: (name, size, offset, folder index, attributes)."""
    rh, rf, rd = reserve or (0, 0, 0)
    opt = b""
    if reserve:
        flags |= 4
        opt += struct.pack("<HBB", rh, rf, rd) + b"H" * rh
    if prev:
        flags |= 1
        opt += b"".join(s + b"\0" for s in prev)
    if nxt:
        flags |= 2
        opt += b"".join(s + b"\0" for s in nxt)
    ftab = b"".join(
        struct.pack("<IIHHHH", size, off, fo, 0x576E, 0xB1AA, attr)
        + name + b"\0" for name, size, off, fo, attr in files)
    coff_files = 36 + len(opt) + len(folders) * (8 + rf)
    pos = coff_files + len(ftab)
    fold = b""
    blob = b""
    for typ, blocks in folders:
        fold += struct.pack("<IHH", pos + len(blob),
                            len(blocks) if ndata is None else ndata, typ)
        fold += b"F" * rf
        for data, un in blocks:
            tail = struct.pack("<HH", len(data), un) + b"D" * rd
            s = cabsum(tail, cabsum(data))
            if badsum:
                s ^= 0x5A5A5A5A
            blob += le32(s) + tail + data
    total = pos + len(blob)
    head = struct.pack("<4sIIIIIBBHHHHH", b"MSCF", 0,
                       total if cbcab is None else cbcab, 0, coff_files, 0,
                       3, 1, len(folders),
                       len(files) if nfiles is None else nfiles,
                       flags, 0x1234, 1 if prev else 0)
    return head + opt + fold + ftab + blob


def mszip(chunks, level=9, strategy=zlib.Z_DEFAULT_STRATEGY):
    out = []
    hist = b""
    for c in chunks:
        if hist:
            z = zlib.compressobj(level, zlib.DEFLATED, -15, 8, strategy, hist)
        else:
            z = zlib.compressobj(level, zlib.DEFLATED, -15, 8, strategy)
        out.append((b"CK" + z.compress(c) + z.flush(), len(c)))
        hist = c[-32768:]
    return out


def lzx_tree(b, prev, lens):
    """Write code lengths as deltas to the previous block's lengths."""
    seq = []
    i = 0
    while i < len(lens):
        run = 0
        while i + run < len(lens) and lens[i + run] == 0:
            run += 1
        if run >= 20:
            run = min(run, 51)
            seq.append((18, run - 20, 5))
            i += run
        elif run >= 4:
            seq.append((17, run - 4, 4))
            i += run
        else:
            seq.append(((prev[i] - lens[i]) % 17, 0, 0))
            i += 1
    freq = [0] * 20
    for s in seq:
        freq[s[0]] += 1
    pl = huff(freq, True)
    pc = canon(pl)
    for l in pl:
        b.put(l, 4)
    for s, v, nb in seq:
        b.put(*pc[s])
        b.put(v, nb)


def lzx(parts, wbits=15, e8=0):
    """One LZX chunk. Parts: (1 verbatim | 2 aligned | 3 uncompressed, data)."""
    slots = {15: 30, 16: 32, 17: 34, 18: 36, 19: 38, 20: 42, 21: 50}[wbits]
    extra = [0 if s < 4 else min(17, s // 2 - 1) for s in range(slots)]
    base = [0]
    for e in extra:
        base.append(base[-1] + (1 << e))
    nmain = 256 + slots * 8
    pmain = [0] * nmain
    plen = [0] * 249
    b = Bits()
    b.put(1 if e8 else 0, 1)
    if e8:
        b.put(e8, 32)
    r = [1, 1, 1]
    buf = b""
    for typ, data in parts:
        start = len(buf)
        buf += data
        b.put(typ, 3)
        b.put(len(data), 24)
        if typ == 3:
            b.put(0, 16 - b.n % 16)
            raw = pad(struct.pack("<III", *r) + data, 2)
            for (v,) in struct.iter_unpack("<H", raw):
                b.put(v, 16)
            continue
        ops = []
        mf = [0] * nmain
        lf = [0] * 249
        for t in lz(buf, start, 257, (1 << wbits) - 3):
            if isinstance(t, int):
                ops.append((t, None, 0, 0))
                mf[t] += 1
                continue
            length, dist = t
            if dist == r[0]:
                slot, foot = 0, 0
            else:
                r = [dist, r[0], r[1]]
                slot = 3
                while base[slot + 1] <= dist + 2:
                    slot += 1
                foot = dist + 2 - base[slot]
            lh = min(length - 2, 7)
            sym = 256 + slot * 8 + lh
            ls = length - 9 if lh == 7 else None
            mf[sym] += 1
            if ls is not None:
                lf[ls] += 1
            ops.append((sym, ls, foot, extra[slot]))
        ml = huff(mf, True)
        ll = huff(lf, True)
        if typ == 2:
            # Eight 3-bit codes: each aligned symbol equals its own code.
            for _i in range(8):
                b.put(3, 3)
        lzx_tree(b, pmain[:256], ml[:256])
        lzx_tree(b, pmain[256:], ml[256:])
        lzx_tree(b, plen, ll)
        pmain, plen = ml, ll
        mc = canon(ml)
        lc = canon(ll)
        for sym, ls, foot, nb in ops:
            b.put(*mc[sym])
            if ls is not None:
                b.put(*lc[ls])
            b.put(foot, nb)
    return b.to_words(), len(buf)


@seed("cab.valid__stored-folders-reserve-utf8")
def _():
    a = b"first file" + b"second file"
    c = b"other folder"
    return cab([(0, [(a[:7], 7), (a[7:], len(a) - 7)]), (0, [(c, len(c))])],
               [(b"one.txt", 10, 0, 0, 0x20),
                (b"dir\\two.txt", 11, 10, 0, 0x21),
                ("\u00fcn\u00ef.txt".encode(), len(c), 0, 1, 0xA0)],
               reserve=(20, 4, 8))


@seed("cab.valid__mszip-history-two-blocks")
def _():
    one = TEXT + bytes(range(64))
    two = TEXT[100:] + one[:300]
    total = len(one) + len(two)
    return cab([(1, mszip([one, two]))],
               [(b"a.txt", 100, 0, 0, 0x20),
                (b"spans-blocks.bin", total - 100, 100, 0, 0x20)])


@seed("cab.valid__lzx-verbatim-aligned-raw-e8")
def _():
    code = b"".join(b"\x55\xe8" + le32(i * 64) + b"\x90\xc3"
                    for i in range(40))
    data, n = lzx([(1, TEXT), (2, code + TEXT), (3, b"raw bytes"),
                   (1, TEXT[50:250])], 15, e8=4096)
    return cab([(3 | 15 << 8, [(data, n)])],
               [(b"text.txt", len(TEXT), 0, 0, 0x20),
                (b"code.exe", n - len(TEXT), len(TEXT), 0, 0x60)])


@seed("cab.valid__sfx-volume-names-fixed-huffman")
def _():
    stub = (b"MZ" + b"\x90\0" * 29 + le32(64)
            + b"This program cannot be run in DOS mode.\r\n$").ljust(512, b"\0")
    body = cab([(1, mszip([TEXT], 9, zlib.Z_FIXED))],
               [(b"readonly.txt", 60, 0, 0, 0x01),
                (b"rest.txt", len(TEXT) - 60, 60, 0, 0x20)],
               prev=(b"disk0.cab", b"Disk 0"), nxt=(b"disk2.cab", b"Disk 2"))
    return stub + body


@seed("cab.boundary__mszip-full-32k-block")
def _():
    full = (TEXT * 60)[:32768].ljust(32768, b"\0")
    return cab([(1, mszip([full, b"!"]))],
               [(b"empty", 0, 0, 0, 0x20), (b"one-byte", 1, 0, 0, 0x20),
                (b"max-minus-1", 32767, 1, 0, 0x20),
                (b"after-32k", 1, 32768, 0, 0x20)])


@seed("cab.boundary__lzx-window21-match257")
def _():
    data, n = lzx([(1, b"A"), (1, b"A" * 257), (2, b"B" * 259 + TEXT),
                   (3, b"z"), (3, b"yy"), (2, TEXT)], 21)
    return cab([(3 | 21 << 8, [(data, n)])], [(b"w" * 255, n, 0, 0, 0x20)])


@seed("cab.semantic__bad-sums-overlap-continued")
def _():
    z = mszip([TEXT])
    return cab([(1, z), (0, [(b"stored data", 11)])],
               [(b"a", 200, 0, 0, 0x20), (b"overlaps-a", 100, 50, 0, 0x20),
                (b"past-end", 5000, 100, 0, 0x20),
                (b"to-next", 30, 0, 0xFFFE, 0x20)],
               badsum=True, nxt=(b"missing.cab", b"None"), cbcab=100)


@seed("cab.malformed__mszip-signature-bad-deflate")
def _():
    good = mszip([TEXT])[0]
    return cab([(1, [good, (b"CX" + good[0][2:], len(TEXT))]),
                (1, [(b"CK\x07\xff\xff\xff\xff", 50)]),
                (2 | 0x1200, [(b"quantum?", 20)])],
               [(b"good", 100, 0, 0, 0x20),
                (b"bad-signature", 2 * len(TEXT) - 100, 100, 0, 0x20),
                (b"bad-deflate", 50, 0, 1, 0x20),
                (b"quantum", 20, 0, 2, 0x20)])


@seed("cab.truncated__lzx-mid-block")
def _():
    data, n = lzx([(2, TEXT + bytes(range(200)) + TEXT)], 16)
    whole = cab([(3 | 16 << 8, [(data, n)])], [(b"cut.bin", n, 0, 0, 0x20)])
    return whole[:-(len(data) // 3)]


@seed("cab.oversized__file-size-and-block-count")
def _():
    data, n = lzx([(1, TEXT)], 21)
    return cab([(3 | 21 << 8, [(data, n)])],
               [(b"huge.bin", 0x7FFF0000, 0, 0, 0x20)],
               ndata=0xFFFF, cbcab=0xFFFFFFFF)


def main():
    if len(sys.argv) != 2:
        print("usage: gen_seeds.py OUTPUT_DIR", file=sys.stderr)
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
            print("%s: %s: %s" % (name, type(exc).__name__, exc),
                  file=sys.stderr)
    print("wrote %d of %d seeds" % (written, len(SEEDS)))
    return 0 if written else 1


if __name__ == "__main__":
    sys.exit(main())
```