```python
#!/usr/bin/env python3
"""Generate deterministic libarchive fuzzing seeds into the directory sys.argv[1]."""
import base64
import heapq
import os
import struct
import sys
import zlib

SEEDS = []
MTIME = 1700000000
TEXT = (b"The quick brown fox jumps over the lazy dog. "
        b"Pack my box with five dozen liquor jugs. "
        b"The quick brown fox jumps over the lazy cat.\n")


def seed(name):
    def deco(func):
        SEEDS.append((name, func))
        return func
    return deco


def pad(data, n):
    return data + b"\0" * (-len(data) % n)


# ------------------------------------------------------------------ bit tools
class Bits:
    """MSB-first bit collector."""

    def __init__(self):
        self.parts = []
        self.count = 0

    def put(self, value, n):
        if n:
            self.parts.append(format(value & ((1 << n) - 1), "0%db" % n))
            self.count += n

    def take(self, unit):
        """Pad with zeros to a multiple of unit bits, return bytes, reset."""
        self.put(0, -self.count % unit)
        s = "".join(self.parts)
        self.parts = []
        self.count = 0
        return int(s, 2).to_bytes(len(s) // 8, "big") if s else b""


def huff_lengths(freq, n):
    """Code lengths of a complete Huffman code with at least two symbols."""
    used = [s for s in range(n) if freq.get(s)]
    for s in range(n):
        if len(used) >= 2:
            break
        if s not in used:
            used.append(s)
    heap = [(max(freq.get(s, 0), 1), s, (s,)) for s in used]
    heapq.heapify(heap)
    lens = [0] * n
    while len(heap) > 1:
        a = heapq.heappop(heap)
        b = heapq.heappop(heap)
        for s in a[2] + b[2]:
            lens[s] += 1
        heapq.heappush(heap, (a[0] + b[0], min(a[1], b[1]), a[2] + b[2]))
    return lens


def huff_codes(lens):
    out = {}
    code = 0
    for n in range(1, max(lens) + 1):
        for s, length in enumerate(lens):
            if length == n:
                out[s] = (code, n)
                code += 1
        code <<= 1
    return out


def count(items):
    freq = {}
    for i in items:
        freq[i] = freq.get(i, 0) + 1
    return freq


def lz77(data, window, maxlen):
    """Greedy matcher: yields ints (literals) and (length, distance) pairs."""
    tokens = []
    last = {}
    i = 0
    while i < len(data):
        key = data[i:i + 3]
        j = last.get(key) if len(key) == 3 else None
        step = 1
        if j is not None and i - j <= window:
            n = 3
            while n < maxlen and i + n < len(data) and data[j + n] == data[i + n]:
                n += 1
            tokens.append((n, i - j))
            step = n
        else:
            tokens.append(data[i])
        for k in range(i, i + step):
            last[data[k:k + 3]] = k
        i += step
    return tokens


def gzip_stored(data):
    """gzip member with stored deflate blocks, so mutations reach the payload."""
    c = zlib.compressobj(0, zlib.DEFLATED, -15)
    body = c.compress(data) + c.flush()
    return (b"\x1f\x8b\x08\0\0\0\0\0\0\x03" + body +
            struct.pack("<II", zlib.crc32(data), len(data)))


# ------------------------------------------------------------------------ tar
def tnum(v, n):
    if isinstance(v, bytes):
        return v.ljust(n, b"\0")[:n]
    return format(v, "0%do" % (n - 1)).encode() + b"\0"


def base256(v, n):
    b = bytearray((v & ((1 << (8 * n)) - 1)).to_bytes(n, "big"))
    b[0] |= 0x80
    return bytes(b)


def tar_hdr(name, size=0, typ=b"0", mode=0o644, link=b"", fmt="ustar",
            prefix=b"", uid=1000, gid=1000, mtime=MTIME, dev=None,
            patch=None, sum_delta=0):
    h = bytearray(512)
    h[0:100] = name.ljust(100, b"\0")[:100]
    h[100:108] = tnum(mode, 8)
    h[108:116] = tnum(uid, 8)
    h[116:124] = tnum(gid, 8)
    h[124:136] = tnum(size, 12)
    h[136:148] = tnum(mtime, 12)
    h[156:157] = typ
    h[157:257] = link.ljust(100, b"\0")[:100]
    if fmt != "v7":
        h[257:265] = b"ustar\x0000" if fmt == "ustar" else b"ustar  \0"
        h[265:297] = b"user".ljust(32, b"\0")
        h[297:329] = b"group".ljust(32, b"\0")
        if dev is not None:
            h[329:337] = tnum(dev[0], 8)
            h[337:345] = tnum(dev[1], 8)
        if fmt == "ustar":
            h[345:500] = prefix.ljust(155, b"\0")[:155]
    for off, val in (patch or {}).items():
        h[off:off + len(val)] = val
    h[148:156] = b" " * 8
    h[148:156] = format(sum(h) + sum_delta, "06o").encode() + b"\0 "
    return bytes(h)


def tar_file(name, data=b"", **kw):
    kw.setdefault("size", len(data))
    return tar_hdr(name, **kw) + pad(data, 512)


def pax_rec(key, value):
    n = len(key) + len(value) + 3
    total = n
    while total != n + len(str(total)):
        total = n + len(str(total))
    return b"%d %s=%s\n" % (total, key, value)


def pax(records, typ=b"x"):
    body = records if isinstance(records, bytes) else b"".join(
        pax_rec(k, v) for k, v in records)
    return tar_file(b"PaxHeaders/entry", body, typ=typ)


def gnu_sparse(name, chunks, realsize, data):
    def structs(items, n):
        return b"".join(tnum(o, 12) + tnum(c, 12) for o, c in items).ljust(
            24 * n, b"\0")
    rest = chunks[4:]
    patch = {345: tnum(MTIME, 12), 357: tnum(MTIME, 12),
             386: structs(chunks[:4], 4),
             482: b"\1" if rest else b"\0", 483: tnum(realsize, 12)}
    out = tar_hdr(name, size=len(data), typ=b"S", fmt="gnu", patch=patch)
    while rest:
        now, rest = rest[:21], rest[21:]
        out += pad(structs(now, 21) + (b"\1" if rest else b"\0"), 512)
    return out + pad(data, 512)


TAR_END = b"\0" * 1024


@seed("tar.valid__pax-attributes-acl-xattr")
def _():
    g = pax([(b"comment", b"global header"), (b"gname", b"staff")], b"g")
    x = pax([
        (b"path", "dir/caf\u00e9-long-name.txt".encode()),
        (b"size", b"12"),
        (b"uid", b"3000000"), (b"gid", b"3000001"),
        (b"uname", b"user"),
        (b"mtime", b"1700000000.123456789"),
        (b"atime", b"1700000001.5"),
        (b"ctime", b"-1.25"),
        (b"LIBARCHIVE.creationtime", b"1600000000.000000001"),
        (b"LIBARCHIVE.xattr.user.k%20ey", base64.b64encode(b"value\0bin").rstrip(b"=")),
        (b"SCHILY.xattr.user.raw", b"a\0b\nc"),
        (b"RHT.security.selinux", b"system_u:object_r:etc_t:s0"),
        (b"SCHILY.fflags", b"nodump,uappnd"),
        (b"SCHILY.dev", b"2049"), (b"SCHILY.ino", b"77"), (b"SCHILY.nlink", b"2"),
        (b"SCHILY.acl.access",
         b"user::rw-,user:lp:r--:71,group::r--,mask::r--,other::---"),
    ])
    y = pax([(b"hdrcharset", b"BINARY"), (b"path", b"raw-\xff\xfe"),
             (b"linkpath", b"target/" + b"t" * 120),
             (b"LIBARCHIVE.symlinktype", b"file")])
    z = pax([(b"SCHILY.acl.ace",
              b"owner@:rwxpaARWcCos:fd-----:allow,user:lp:r-------------:------:deny:71,"
              b"everyone@:r-----a-R-c--s:-------:allow")])
    return (g + x + tar_file(b"short", b"hello world\n") +
            y + tar_hdr(b"l", typ=b"2", link=b"t", mode=0o777) +
            z + tar_file(b"nfs4", b"ace") + TAR_END)


@seed("tar.valid__gnu-longname-longlink-sparse")
def _():
    name = b"deep/" * 30 + b"file.txt\0"
    link = b"target/" * 25 + b"end\0"
    out = tar_file(b"././@LongLink", link, typ=b"K", fmt="gnu")
    out += tar_file(b"././@LongLink", name, typ=b"L", fmt="gnu")
    out += tar_hdr(name[:100], typ=b"2", link=link[:100], fmt="gnu")
    out += tar_hdr(b"volume-label", typ=b"V", fmt="gnu")
    out += tar_file(b"big-ids", b"x", fmt="gnu",
                    uid=base256(5000000, 8), gid=base256(-2, 8),
                    mtime=base256(-86400, 12))
    chunks = [(i * 1024, 16) for i in range(6)] + [(8192, 0)]
    out += gnu_sparse(b"old-sparse", chunks, 8192, bytes(range(65, 81)) * 6)
    return out + tar_file(b"after", b"after sparse", fmt="gnu") + TAR_END


@seed("tar.valid__pax-gnu-sparse-1-0")
def _():
    smap = pad(b"3\n0\n10\n4096\n20\n16384\n0\n", 512)
    out = pax([(b"GNU.sparse.major", b"1"), (b"GNU.sparse.minor", b"0"),
               (b"GNU.sparse.name", b"sparse/real-name"),
               (b"GNU.sparse.realsize", b"16384")])
    out += tar_file(b"GNUSparseFile.0/real-name", smap + b"0123456789" * 3)
    out += pax([(b"GNU.sparse.size", b"3000"), (b"GNU.sparse.numblocks", b"2"),
                (b"GNU.sparse.offset", b"100"), (b"GNU.sparse.numbytes", b"5"),
                (b"GNU.sparse.offset", b"2000"), (b"GNU.sparse.numbytes", b"6")])
    out += tar_file(b"sparse-0-0", b"abcdefghijk")
    return out + TAR_END


@seed("tar.valid__concatenated-mac-metadata-types")
def _():
    finder = b"TEXTttxt".ljust(32, b"\0")
    apple = (struct.pack(">II16sHIII", 0x00051607, 0x00020000,
                         b"Mac OS X        ", 1, 9, 38, 32) + finder)
    out = tar_file(b"dir/._doc", apple) + tar_file(b"dir/doc", b"mac file")
    out += tar_file(b"acl", b"1000005\0user::rw-,user:lp:r--:71,group::r--,"
                    b"mask:r--,other:r--\0", typ=b"A")
    out += tar_file(b"solaris", b"with acl")
    out += TAR_END
    out += tar_hdr(b"v7dir/", typ=b"\0", mode=0o755, fmt="v7")
    out += tar_file(b"v7dir/file", b"old tar", typ=b"\0", fmt="v7")
    out += tar_hdr(b"v7dir/hard", typ=b"1", link=b"v7dir/file", fmt="v7")
    out += tar_hdr(b"null", typ=b"3", dev=(1, 3), prefix=b"some/prefix")
    out += tar_hdr(b"disk", typ=b"4", dev=(8, 1))
    out += tar_hdr(b"fifo", typ=b"6")
    out += tar_file(b"contiguous", b"seven", typ=b"7")
    return out + TAR_END


@seed("tar.boundary__ustar-field-limits")
def _():
    out = tar_hdr(b"n" * 100, prefix=b"p" * 155, uid=0o7777777, gid=0,
                  mode=0o7777, mtime=0o77777777777)
    out += tar_file(b"s511", b"a" * 511)
    out += tar_file(b"s512", b"b" * 512)
    out += tar_file(b"s513", b"c" * 513, uid=b"77777777", gid=b"00000000")
    out += tar_hdr(b"link", typ=b"2", link=b"l" * 100)
    out += tar_hdr(b"maxtime", mtime=base256((1 << 63) - 1, 12),
                   uid=base256((1 << 55) - 1, 8))
    out += tar_hdr(b"mintime", mtime=base256(-(1 << 63), 12))
    out += tar_hdr(b"overtime", mtime=base256(1 << 63, 12))
    return out + TAR_END


@seed("tar.boundary__sparse-0-1-map-and-record-lengths")
def _():
    out = pax([(b"comment", b"c" * 87), (b"comment", b"d" * 88),
               (b"a", b""), (b"mtime", b"9223372036854775807.999999999"),
               (b"atime", b"-9223372036854775808"),
               (b"GNU.sparse.name", b"m"), (b"GNU.sparse.size", b"1024"),
               (b"GNU.sparse.numblocks", b"4"),
               (b"GNU.sparse.map", b"0,0,0,1,511,2,1023,1")])
    out += tar_file(b"map", b"WXYZ")
    out += pax([(b"GNU.sparse.name", b"hole"), (b"GNU.sparse.size", b"1"),
                (b"GNU.sparse.numblocks", b"1"), (b"GNU.sparse.map", b"1,0")])
    out += tar_file(b"hole", b"")
    return out + pax(b"") + tar_file(b"empty-pax", b"e") + TAR_END


@seed("tar.semantic__conflicting-sizes-and-overlapping-sparse")
def _():
    out = pax([(b"size", b"600"), (b"SCHILY.realsize", b"5")])
    out += tar_hdr(b"pax-size-wins", size=3) + pad(b"z" * 600, 512)
    out += tar_file(b"hardlink-with-body", b"body", typ=b"1", link=b"pax-size-wins")
    out += tar_hdr(b"dir-with-size/", typ=b"5", size=0o1000)
    out += gnu_sparse(b"overlap", [(1000, 8), (4, 16), (0, 8)], 10, b"q" * 32)
    out += tar_file(b"bad-checksum", b"sum", sum_delta=1)
    return out + TAR_END


@seed("tar.malformed__pax-records")
def _():
    good = pax_rec(b"uname", b"user")
    bodies = [
        good + b"12 no-equals\n" + pax_rec(b"gname", b"g"),
        good + b"14 path=abcdeX" + good,
        pax_rec(b"LIBARCHIVE.xattr.%zz", b"*not base64*") +
        pax_rec(b"SCHILY.acl.access", b"user:::rwz,,bogus:x:y:z") +
        pax_rec(b"mtime", b"12x.9y"),
        pax_rec(b"GNU.sparse.size", b"9") + pax_rec(b"GNU.sparse.map", b"1,x,,4"),
        good + b"abc path=x\n",
        good + b"9999 path=x\n",
    ]
    out = b""
    for i, body in enumerate(bodies):
        out += pax(body) + tar_file(b"f%d" % i, b"data")
    return out + TAR_END


@seed("tar.truncated__gnu-sparse-extension-block")
def _():
    chunks = [(i * 512, 8) for i in range(30)]
    full = gnu_sparse(b"cut", chunks, 30 * 512, b"s" * 240)
    first = tar_file(b"first", b"complete", fmt="gnu")
    return first + full[:512 + 512 + 100]


@seed("tar.oversized__sparse-1-0-entry-count")
def _():
    out = pax([(b"GNU.sparse.major", b"1"), (b"GNU.sparse.minor", b"0"),
               (b"GNU.sparse.name", b"huge"),
               (b"GNU.sparse.realsize", b"4611686018427387904")])
    smap = b"9999999\n" + b"".join(b"%d\n1\n" % (i * 1000000007) for i in range(40))
    return out + tar_hdr(b"huge", size=base256(1 << 40, 12)) + pad(smap, 512)


# ----------------------------------------------------------------------- cpio
def newc(name, data=b"", mode=0o100644, ino=1, nlink=1, magic=b"070701",
         check=0, size=None, namesize=None, rdev=(0, 0)):
    n = name + b"\0"
    vals = [ino, mode, 1000, 1000, nlink, MTIME,
            len(data) if size is None else size, 8, 1, rdev[0], rdev[1],
            len(n) if namesize is None else namesize, check]
    h = magic + b"".join(b"%08X" % v for v in vals)
    return pad(h + n, 4) + pad(data, 4)


def odc(name, data=b"", mode=0o100644, ino=1, nlink=1, uid=1000, gid=1000,
        dev=1, rdev=0, mtime=MTIME):
    n = name + b"\0"
    h = "070707" + "".join(format(v, "06o") for v in
                           (dev, ino, mode, uid, gid, nlink, rdev))
    h += format(mtime, "011o") + format(len(n), "06o") + format(len(data), "011o")
    return h.encode() + n + data


def bincpio(name, data=b"", mode=0o100644, ino=1, nlink=1, rdev=0, end="<",
            size=None):
    n = name + b"\0"
    size = len(data) if size is None else size
    h = struct.pack(end + "13H", 0o070707, 1, ino, mode, 1000, 1000, nlink, rdev,
                    MTIME >> 16, MTIME & 0xFFFF, len(n), size >> 16, size & 0xFFFF)
    return h + pad(n, 2) + pad(data, 2)


def afio(name, data=b"", mode=0o100644, ino=1):
    n = name + b"\0"
    h = "070727%08x%016xm%06o%08x%08x%08x%08x%016xn%04x%04x%04xs%016x:" % (
        1, ino, mode, 1000, 1000, 1, 0, MTIME, len(n), 0, 0, len(data))
    return h.encode() + n + data


@seed("cpio.valid__newc-crc-hardlinks-symlink")
def _():
    m = b"070702"
    body = b"shared body\n"
    out = newc(b"dir", mode=0o040755, ino=2, nlink=2, magic=m)
    out += newc(b"dir/a", ino=5, nlink=2, magic=m)
    out += newc(b"dir/b", body, ino=5, nlink=2, magic=m, check=sum(body))
    out += newc(b"sym", b"dir/a", mode=0o120777, ino=6, magic=m, check=sum(b"dir/a"))
    out += newc(b"tty", mode=0o020600, ino=7, magic=m, rdev=(5, 1))
    return out + newc(b"TRAILER!!!", mode=0, ino=0, magic=m)


@seed("cpio.valid__old-binary-little-endian")
def _():
    out = bincpio(b"d", mode=0o040755, ino=2)
    out += bincpio(b"odd", b"12345", ino=3, nlink=2)
    out += bincpio(b"hard", b"12345", ino=3, nlink=2)
    out += bincpio(b"ln", b"odd", mode=0o120777, ino=4)
    out += bincpio(b"dev", mode=0o060600, ino=5, rdev=0x0801)
    return out + bincpio(b"TRAILER!!!", mode=0, ino=0)


@seed("cpio.boundary__odc-field-limits")
def _():
    m = 0o777777
    out = odc(b"max", b"", ino=m, nlink=m, uid=m, gid=m, dev=m, rdev=m,
              mtime=0o77777777777)
    out += odc(b"", b"empty name", ino=0, nlink=0, uid=0, gid=0, dev=0, mtime=0)
    out += odc(b"one", b"1", ino=2)
    out += odc(b"L" * 1023, b"", ino=3)
    out += odc(b"emptylink", b"", mode=0o120777, ino=4)
    return out + odc(b"TRAILER!!!", mode=0, ino=0)


@seed("cpio.semantic__big-endian-contradictory-links")
def _():
    out = bincpio(b"x", b"first", ino=9, nlink=2, end=">")
    out += bincpio(b"y", b"other length", ino=9, nlink=2, end=">")
    out += bincpio(b"z", b"third", ino=9, nlink=2, end=">")
    out += bincpio(b"dir-with-data", b"data", mode=0o040755, ino=10, end=">")
    out += bincpio(b"nul\0inside", b"n", mode=0o170000, ino=11, end=">")
    out += bincpio(b"short", b"abcd", ino=12, size=40, end=">")
    return out + bincpio(b"TRAILER!!!", b"tail", mode=0, ino=0, end=">")


@seed("cpio.malformed__newc-junk-resync-bad-hex")
def _():
    bad = bytearray(newc(b"badhex", b"data", ino=3))
    bad[54:62] = b"0000zz04"
    return (newc(b"ok", b"fine") + b"junk0707070701 07070" * 3 +
            newc(b"resynced", b"found again", ino=2) + bytes(bad) +
            newc(b"last", b"end", ino=4, magic=b"070703") +
            newc(b"TRAILER!!!", mode=0, ino=0))


@seed("cpio.truncated__afio-large-header")
def _():
    second = afio(b"second", b"never complete", ino=1 << 40)
    return afio(b"first", b"afio large ascii") + second + afio(b"third", b"t")[:90]


@seed("cpio.oversized__newc-symlink-one-mebibyte")
def _():
    return (newc(b"ok", b"fine") +
            newc(b"link", b"short target", mode=0o120777, ino=2, size=1 << 20) +
            newc(b"file", b"tiny", ino=3, size=0xFFFFFFFF, namesize=1 << 20))


# ------------------------------------------------------------------------- ar
AR = b"!<arch>\n"


def ar_hdr(name, size, mode=0o100644, fmag="`\n"):
    h = "%-16s%-12s%-6s%-6s%-8s%-10s" % (name, MTIME, 1000, 1000,
                                        format(mode, "o"), size)
    return h.encode() + fmag.encode()


def ar_member(name, data, **kw):
    return ar_hdr(name, len(data), **kw) + data + (b"\n" if len(data) & 1 else b"")


@seed("ar.valid__gnu-symbols-and-string-table")
def _():
    table = b"a-very-long-member-name.o/\nsecond-very-long-name.o/\n"
    syms = struct.pack(">II", 1, 160) + b"main\0"
    return (AR + ar_member("/", syms) + ar_member("//", table) +
            ar_member("short.o/", b"odd") + ar_member("/0", b"long one") +
            ar_member("/27", b"long two!"))


@seed("ar.boundary__bsd-name-length-equals-size")
def _():
    out = AR + ar_member("__.SYMDEF", struct.pack("<II", 0, 0))
    out += ar_member("#1/8", b"only-nam")
    out += ar_member("#1/1", b"xD")
    out += ar_member("#1/20", b"padded-name\0\0\0\0\0\0\0\0\0content")
    out += ar_member("sixteen-chars-xx", b"")
    out += ar_member("#1/0", b"zero")
    return out + ar_member("#1/5", b"four")


@seed("ar.semantic__gnu-name-offset-outside-table")
def _():
    table = b"first-long-member.o/\nsecond-long-member.o/\n"
    return (AR + ar_member("//", table) + ar_member("/6", b"mid-name offset") +
            ar_member("/%d" % (len(table) - 1), b"last byte") +
            ar_member("/%d" % len(table), b"past the end"))


@seed("ar.malformed__string-table-syntax")
def _():
    return (AR + ar_member("ok.o/", b"good") +
            ar_member("//", b"no-slash-terminator\nbad\\name/\n/\n\n") +
            ar_member("/0", b"uses table") +
            ar_hdr("bad.o/", "12x", fmag="!\n") + b"data")


@seed("ar.truncated__bsd-long-name")
def _():
    return (AR + ar_member("#1/12", b"complete.o\0\0payload ") +
            ar_hdr("#1/32", 64) + b"cut-in-the-mi")


@seed("ar.oversized__string-table-one-gibibyte")
def _():
    return (AR + ar_member("/SYM64/", struct.pack(">QQ", 1 << 60, 8)) +
            ar_hdr("//", 1 << 30) + b"tiny-table-name.o/\n")


# ---------------------------------------------------------------------- mtree
@seed("mtree.valid__set-unset-digests-devices")
def _():
    return ("""#mtree
# comment line
/set type=file uid=1000 gid=1000 uname=user gname=group mode=0644 nlink=1
.    type=dir mode=0755 nlink=3
    seed\\040file\\011x size=5 time=1700000000.123456789 \\
        md5digest=5d41402abc4b2a76b9719d911017c592 \\
        sha1digest=aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d cksum=3287646509
    seed-sha2 size=0 flags=uchg,nodump optional \\
        sha256=%s sha512=%s sha384=%s rmd160=%s
    seed-link type=link link=seed\\040file mode=0777
/unset uname gname
    seed-dir type=dir mode=u=rwx,go=rx ignore
        seed-null type=char device=linux,1,3
        seed-disk type=block device=freebsd,4,0x10002 resdevice=native,8,1
        seed-bsdos type=block device=bsdos,1,2,3
        seed-raw type=char device=0x103 inode=42
        seed-fifo type=fifo
        seed-sock type=socket nochange
    ..
/unset all
./seed-dir/seed-full-path type=file mode=0600 contents=seed-no-such-file
..
""" % ("ab" * 32, "cd" * 64, "ef" * 48, "12" * 20)).encode()


@seed("mtree.valid__netbsd-path-last-form")
def _():
    return (b"type=dir mode=0755 uid=0 gid=0 ./\n"
            b"type=dir mode=0755 time=1700000000.0 ./seedtree\n"
            b"type=file mode=0644 size=12 time=1700000000.5 ./seedtree/one\n"
            b"type=link mode=0777 link=one ./seedtree/two\n"
            b"type=char mode=0600 device=netbsd,2,300 ./seedtree/dev\n"
            b"type=file mode=0644 size=3 ./seedtree/sp\\040ace\n")


@seed("mtree.boundary__numeric-limits")
def _():
    return (b"#mtree v2.0\n"
            b"seed-a type=file size=9223372036854775807 uid=0 gid=0 mode=0\n"
            b"seed-b type=file size=9223372036854775808 uid=9223372036854775807 mode=07777\n"
            b"seed-c type=file size=-1 gid=-1 nlink=4294967295 mode=010000\n"
            b"seed-d type=file time=9223372036854775807.999999999\n"
            b"seed-e type=file time=-9223372036854775808.0 inode=18446744073709551615\n"
            b"seed-f type=file time=1.1000000000 size=0x7fffffffffffffff\n"
            b"seed-g type=char device=linux,4294967295,4294967295\n"
            b"\\000\\377\\400 type=file size=0\n"
            b"s type=file size=01")


@seed("mtree.semantic__duplicate-entries-conflicting-types")
def _():
    return (b"#mtree\n"
            b"/set type=dir mode=0755\n"
            b"..\n..\n"
            b"./seed-x type=file size=10 size=20 link=elsewhere\n"
            b"./seed-x type=file uid=7 mode=0600\n"
            b"./seed-x type=dir gid=8\n"
            b"seed-y type=link\n"
            b"seed-z type=file device=linux,1,1\n"
            b"seed-w type=block size=99\n"
            b"/unset neverset\n"
            b"./seed-y/../seed-x type=file optional nochange\n")


@seed("mtree.malformed__keyword-values")
def _():
    return (b"#mtree\n"
            b"seed-a type=file md5=xyz sha1=abc\n"
            b"seed-b type=file sha256=" + b"a" * 63 + b"\n"
            b"seed-c type=char device=linux,1\n"
            b"seed-d type=char device=nosuchos,1,2\n"
            b"seed-e type=banana mode=rwx time=.5. =novalue size\n"
            b"seed-f type=char device=native,1,2,3,4,5\n"
            b"seed-g\\09\\ type=file unknownkey=1\n"
            b"/bogus type=file\n"
            b"seed-h type=file\n")


@seed("mtree.truncated__line-continuation")
def _():
    return (b"#mtree\n/set type=file uid=0 mode=0644\n"
            b"seed-a size=1 \\\n   gid=0 \\\n   time=1.0\n"
            b"seed-b size=2 \\\n   sha256digest=0123456789abcdef \\\n  link=\\04")


@seed("mtree.oversized__deep-tree-and-huge-size")
def _():
    out = b"#mtree\n/set type=dir mode=0755\n"
    for i in range(200):
        out += b"seed-level-%d\n" % i
    out += b"seed-leaf type=file size=9000000000000000000 nlink=2147483647 "
    return out + b"flags=" + b"nodump," * 100 + b"uchg\n"


# ----------------------------------------------------------------------- warc
def warc(typ, body, uri=None, ver="1.0", date="2023-11-14T22:13:20Z",
         length=None, extra=""):
    h = "WARC/%s\r\nWARC-Type: %s\r\n" % (ver, typ)
    if uri is not None:
        h += "WARC-Target-URI: %s\r\n" % uri
    if date is not None:
        h += "WARC-Date: %s\r\n" % date
    h += "WARC-Record-ID: <urn:uuid:00000000-0000-4000-8000-000000000001>\r\n"
    h += extra
    if length != "":
        h += "Content-Length: %s\r\n" % (len(body) if length is None else length)
    return h.encode() + b"\r\n" + body + b"\r\n\r\n"


@seed("warc.valid__info-resource-response")
def _():
    http = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
            b"Content-Length: 13\r\n\r\n<html></html>")
    return (warc("warcinfo", b"software: seed\r\nformat: WARC File Format 1.0\r\n",
                 extra="Content-Type: application/warc-fields\r\n") +
            warc("resource", b"file body", "file:///seed/dir/file.txt",
                 extra="Last-Modified: 2020-02-29T12:00:00Z\r\n") +
            warc("request", b"GET / HTTP/1.1\r\n\r\n", "http://example.com/a") +
            warc("response", http, "http://example.com/dir/index.html",
                 extra="Content-Type: application/http;msgtype=response\r\n") +
            warc("metadata", b"k: v\r\n", "http://example.com/a"))


@seed("warc.valid__gzip-member-per-record-v0-18")
def _():
    recs = [warc("warcinfo", b"software: seed\r\n", ver="0.18"),
            warc("resource", b"one", "https://example.com/one", ver="0.18"),
            warc("conversion", b"conv", "https://example.com/c", ver="0.18"),
            warc("resource", b"two", "ftp://example.com/pub/two", ver="0.18")]
    return b"".join(gzip_stored(r) for r in recs)


@seed("warc.boundary__zero-length-and-date-limits")
def _():
    return (warc("resource", b"", "file:///a", ver="0.12",
                 date="1970-01-01T00:00:00Z") +
            warc("resource", b"1", "file:///b", date="9999-12-31T23:59:59Z") +
            warc("resource", b"2", "a://b", date="2000-02-29T23:59:60Z") +
            warc("resource", b"3", "file:///" + "u" * 1000,
                 date="1900-01-01T00:00:00Z") +
            warc("response", b"", "x", length="00000000000000000000"))


@seed("warc.semantic__length-swallows-next-record")
def _():
    inner = warc("resource", b"swallowed", "file:///inner")
    return (warc("resource", b"dir body", "http://example.com/dir/") +
            warc("resource", b"abc", "file:///outer", length=3 + 4 + len(inner)) +
            inner +
            warc("resource", b"dup", "file:///dup",
                 extra="Content-Length: 1\r\nWARC-Type: warcinfo\r\n") +
            warc("resource", b"longer than announced", "file:///short", length=4))


@seed("warc.malformed__uri-and-missing-length")
def _():
    return (warc("resource", b"ok", "file:///ok") +
            warc("resource", b"sp", "file:///has space\tand tab") +
            warc("resource", b"no scheme", "://") +
            warc("nonsense", b"??", "file:///t") +
            warc("resource", b"bad mtime", "file:///m",
                 extra="Last-Modified: yesterday\r\n") +
            warc("resource", b"no length", "file:///n", length=""))


@seed("warc.truncated__second-record-body")
def _():
    second = warc("response", TEXT * 2, "http://example.com/cut")
    return warc("resource", b"whole", "file:///whole") + second[:-len(TEXT) - 20]


@seed("warc.oversized__content-length-int64-max")
def _():
    return (warc("resource", b"ok", "file:///ok") +
            warc("resource", b"tiny", "file:///huge", length=(1 << 63) - 1))


# ------------------------------------------------------------------------ lha
def crc16(data):
    crc = 0
    for b in data:
        crc ^= b
        for _bit in range(8):
            crc = (crc >> 1) ^ (0xA001 if crc & 1 else 0)
    return crc


def put_pt(w, lens, nbits, special):
    n = len(lens)
    while n and not lens[n - 1]:
        n -= 1
    w.put(n, nbits)
    i = 0
    while i < n:
        k = lens[i]
        if k <= 6:
            w.put(k, 3)
        else:
            w.put((1 << (k - 3)) - 2, k - 3)
        i += 1
        if i == special:
            while i < 6 and not lens[i]:
                i += 1
            w.put(i - 3, 2)


def lzh_block(w, tokens, method):
    pbits, np = {5: (4, 14), 6: (5, 16), 7: (5, 17)}[method]
    csyms = [t if isinstance(t, int) else 256 + t[0] - 3 for t in tokens]
    psyms = [(t[1] - 1).bit_length() for t in tokens if not isinstance(t, int)]
    clens = huff_lengths(count(csyms), 510)
    ccodes = huff_codes(clens)
    cl = list(clens)
    while not cl[-1]:
        cl.pop()
    ops = []
    i = 0
    while i < len(cl):
        if cl[i]:
            ops.append((cl[i] + 2, 0, 0))
            i += 1
            continue
        run = 0
        while cl[i + run] == 0:
            run += 1
        if run >= 20:
            run = min(run, 531)
            ops.append((2, run - 20, 9))
        elif run >= 3:
            run = min(run, 18)
            ops.append((1, run - 3, 4))
        else:
            run = 1
            ops.append((0, 0, 0))
        i += run
    tlens = huff_lengths(count(o[0] for o in ops), 19)
    tcodes = huff_codes(tlens)
    w.put(len(tokens), 16)
    put_pt(w, tlens, 5, 3)
    w.put(len(cl), 9)
    for sym, val, n in ops:
        w.put(*tcodes[sym])
        w.put(val, n)
    pcodes = {}
    if psyms:
        plens = huff_lengths(count(psyms), np)
        pcodes = huff_codes(plens)
        put_pt(w, plens, pbits, -1)
    else:
        w.put(0, pbits)
        w.put(0, pbits)
    for t, c in zip(tokens, csyms):
        w.put(*ccodes[c])
        if not isinstance(t, int):
            pos = t[1] - 1
            p = pos.bit_length()
            w.put(*pcodes[p])
            if p > 1:
                w.put(pos, p - 1)


def lzh(data, method, blocks=1):
    window = {5: 8192, 6: 32768, 7: 65536}[method]
    tokens = lz77(data, window, 256)
    w = Bits()
    step = max(1, -(-len(tokens) // blocks))
    for i in range(0, len(tokens), step):
        lzh_block(w, tokens[i:i + step], method)
    return w.take(8)


def ext_chain(exts, width):
    out = b""
    for typ, data in exts:
        out += (len(data) + 1 + width).to_bytes(width, "little")
        out += bytes([typ]) + data
    return out + b"\0" * width


DOS_TIME = (((2023 - 1980) << 9 | 11 << 5 | 14) << 16) | (22 << 11 | 13 << 5 | 10)


def lha0(name, method, comp, orig, crc, unix=True, sum_delta=0):
    body = method + struct.pack("<IIIBB", len(comp), orig, DOS_TIME, 0x20, 0)
    body += bytes([len(name)]) + name + struct.pack("<H", crc)
    if unix:
        body += b"U\0" + struct.pack("<IHHH", MTIME, 0o100644, 1000, 1000)
    return bytes([len(body), (sum(body) + sum_delta) & 255]) + body + comp


def lha1(name, method, comp, orig, crc, exts=()):
    chain = ext_chain(exts, 2)
    body = method + struct.pack("<IIIBB", len(comp) + len(chain) - 2, orig,
                                DOS_TIME, 0x20, 1)
    body += bytes([len(name)]) + name + struct.pack("<H", crc) + b"U" + chain[:2]
    return bytes([len(body), sum(body) & 255]) + body + chain[2:] + comp


def lha2(method, comp, orig, crc, exts=(), compsize=None):
    chain = ext_chain([(0, b"\0\0")] + list(exts), 2)
    if (24 + len(chain)) & 255 == 0:
        chain += b"\0"
    h = bytearray(struct.pack("<H5sIIIBBHB", 24 + len(chain), method,
                              len(comp) if compsize is None else compsize,
                              orig, MTIME, 0x20, 2, crc, 0x55) + chain)
    h[27:29] = struct.pack("<H", crc16(h))
    return bytes(h) + comp


def lha3(method, comp, orig, crc, exts=()):
    chain = ext_chain([(0, b"\0\0")] + list(exts), 4)
    h = bytearray(struct.pack("<H5sIIIBBHBI", 4, method, len(comp), orig, MTIME,
                              0x20, 3, crc, 0x55, 28 + len(chain)) + chain)
    h[33:35] = struct.pack("<H", crc16(h))
    return bytes(h) + comp


@seed("lha.valid__level2-lh5-unix-extensions")
def _():
    data = TEXT * 4
    unix = [(0x50, struct.pack("<H", 0o100640)), (0x51, struct.pack("<HH", 100, 1000)),
            (0x52, b"group"), (0x53, b"user"), (0x54, struct.pack("<I", MTIME))]
    out = lha2(b"-lhd-", b"", 0, 0, [(2, b"dir\xffsub\xff"),
                                     (0x50, struct.pack("<H", 0o040755))])
    out += lha2(b"-lh5-", lzh(data, 5, 2), len(data), crc16(data),
                [(1, b"file.txt"), (2, b"dir\xffsub\xff")] + unix)
    out += lha2(b"-lhd-", b"", 0, 0, [(1, b"link|file.txt"), (2, b"dir\xff"),
                                      (0x50, struct.pack("<H", 0o120777))])
    return out + b"\0"


@seed("lha.valid__level3-lh7-utf16-names-filetimes")
def _():
    data = bytes(range(256)) + TEXT * 3 + bytes(range(256))
    comp = lzh(data, 7)
    ft = (MTIME + 11644473600) * 10000000
    exts = [(0x44, struct.pack("<I", 932)),
            (0x45, "na\u00efve-\u65e5\u672c.txt".encode("utf-16-le")),
            (0x46, "top\uffffsub\uffff".encode("utf-16-le")),
            (0x40, struct.pack("<H", 0x21)),
            (0x41, struct.pack("<QQQ", ft, ft + 1, ft + 2)),
            (0x42, struct.pack("<QQ", len(comp), len(data))),
            (0x3F, b"comment")]
    return (lha3(b"-lh7-", comp, len(data), crc16(data), exts) +
            lha3(b"-lh0-", b"stored", 6, crc16(b"stored"), [(1, b"plain")]) + b"\0")


@seed("lha.boundary__level1-lh6-name-and-extension-sizes")
def _():
    run = b"\0" * 600
    out = lha1(b"", b"-lh6-", lzh(run, 6), len(run), crc16(run),
               [(1, b"n"), (0x3F, b""), (2, b"\xff")])
    out += lha1(b"m" * 228, b"-lh0-", b"", 0, 0)
    out += lha1(b"one", b"-lh6-", lzh(b"Z", 6), 1, crc16(b"Z"), [(0x50, b"")])
    out += lha1(b"e", b"-lh0-", b"x", 1, crc16(b"x"), [(1, b"w" * 1000)])
    return out + b"\0"


@seed("lha.semantic__level0-wrong-crc-and-sizes")
def _():
    data = TEXT * 2
    comp = lzh(data, 5)
    out = lha0(b"dir\\badcrc", b"-lh0-", b"stored", 6, 0x1234)
    out += lha0(b"lz4", b"-lz4-", b"four", 9, crc16(b"four"), unix=False)
    out += lha0(b"orig-small", b"-lh5-", comp, 20, crc16(data))
    out += lha0(b"orig-large", b"-lh5-", comp, len(data) + 500, crc16(data))
    out += lha0(b"unsupported", b"-lh1-", b"abcd", 8, 0)
    return out + lha0(b"badsum", b"-lh0-", b"s", 1, crc16(b"s"), sum_delta=1) + b"\0"


@seed("lha.malformed__level2-oversubscribed-huffman")
def _():
    w = Bits()
    w.put(50, 16)
    w.put(19, 5)
    for i in range(19):
        w.put(1, 3)
        if i == 2:
            w.put(0, 2)
    w.put(510, 9)
    w.put(0x5A5A5A5A5A, 40)
    bad = w.take(8)
    w.put(5, 16)        # second member: constant tables with illegal symbols
    w.put(0, 5)
    w.put(31, 5)
    w.put(0, 9)
    w.put(511, 9)
    w.put(0, 4)
    w.put(15, 4)
    const = w.take(8) + b"\0" * 8
    return (lha2(b"-lh5-", bad, 100, 0, [(1, b"oversubscribed")]) +
            lha2(b"-lh5-", const, 100, 0, [(1, b"constant"), (0x41, b"short")]) +
            b"\0")


@seed("lha.truncated__level1-lh5-bitstream")
def _():
    data = bytes((i * 7 + i // 5) & 255 for i in range(400)) + TEXT
    comp = lzh(data, 5)
    first = lha1(b"whole", b"-lh5-", lzh(TEXT, 5), len(TEXT), crc16(TEXT))
    second = lha1(b"cut", b"-lh5-", comp, len(data), crc16(data),
                  [(2, b"dir\xff"), (0x54, struct.pack("<I", MTIME))])
    return first + second[:-len(comp) // 2]


@seed("lha.oversized__level2-64bit-sizes")
def _():
    comp = lzh(TEXT, 5)
    return lha2(b"-lh5-", comp, 0xFFFFFFFF, crc16(TEXT),
                [(1, b"huge"), (0x42, struct.pack("<QQ", (1 << 62), (1 << 63) - 1))],
                compsize=0xFFFFFFFF)


# ------------------------------------------------------------------------ cab
def cab_sum(data, start=0):
    s = start
    whole = len(data) & ~3
    for (v,) in struct.iter_unpack("<I", data[:whole]):
        s ^= v
    return s ^ int.from_bytes(data[whole:], "big")


def cfdata(payload, uncomp, dres=0, delta=0):
    tail = struct.pack("<HH", len(payload), uncomp) + b"D" * dres
    s = cab_sum(tail, cab_sum(payload)) ^ delta
    return struct.pack("<I", s) + tail + payload


def cab(folders, files, hres=None, fres=0, dres=0, prev=None, nxt=None,
        delta=0, ndata=None, nfiles=None, total=None):
    """folders: (type, [(payload, uncompressed size)]);
    files: (name, size, offset, folder, attributes)."""
    flags = (1 if prev else 0) | (2 if nxt else 0) | (4 if hres is not None else 0)
    opt = b""
    if hres is not None:
        opt += struct.pack("<HBB", len(hres), fres, dres) + hres
    for pair in (prev, nxt):
        if pair:
            opt += pair[0] + b"\0" + pair[1] + b"\0"
    files_off = 36 + len(opt) + len(folders) * (8 + fres)
    fblob = b"".join(
        struct.pack("<IIHHHH", size, off, fold, DOS_TIME >> 16, DOS_TIME & 0xFFFF,
                    attr) + name + b"\0" for name, size, off, fold, attr in files)
    pos = files_off + len(fblob)
    dirs = datas = b""
    for ctype, blocks in folders:
        blob = b"".join(cfdata(p, u, dres, delta) for p, u in blocks)
        dirs += struct.pack("<IHH", pos + len(datas),
                            len(blocks) if ndata is None else ndata, ctype)
        dirs += b"F" * fres
        datas += blob
    end = pos + len(datas)
    head = struct.pack("<4sIIIIIBBHHHHH", b"MSCF", 0, end if total is None else total,
                       0, files_off, 0, 3, 1, len(folders),
                       len(files) if nfiles is None else nfiles, flags, 1234, 0)
    return head + opt + dirs + fblob + datas


def mszip(data):
    blocks = []
    prev = b""
    for i in range(0, len(data), 32768):
        chunk = data[i:i + 32768]
        if prev:
            c = zlib.compressobj(9, zlib.DEFLATED, -15, zdict=prev)
        else:
            c = zlib.compressobj(9, zlib.DEFLATED, -15)
        blocks.append((b"CK" + c.compress(chunk) + c.flush(), len(chunk)))
        prev = chunk
    return blocks


class LZX:
    VERBATIM, ALIGNED, RAW = 1, 2, 3

    def __init__(self, window, e8=None):
        self.w = Bits()
        self.out = b""
        self.window = window
        slots = {15: 30, 16: 32, 17: 34, 18: 36, 19: 38, 20: 42, 21: 50}[window]
        self.slots = []
        base = 0
        for s in range(slots):
            extra = 0 if s < 4 else min(17, (s >> 1) - 1)
            self.slots.append((base, extra))
            base += 1 << extra
        self.main = [0] * (256 + 8 * slots)
        self.length = [0] * 249
        self.r = [1, 1, 1]
        if e8 is None:
            self.w.put(0, 1)
        else:
            self.w.put(1, 1)
            self.w.put(e8 >> 16, 16)
            self.w.put(e8 & 0xFFFF, 16)

    def flush(self):
        raw = self.w.take(16)
        swapped = bytearray(raw)
        swapped[0::2], swapped[1::2] = raw[1::2], raw[0::2]
        self.out += bytes(swapped)

    def put_lens(self, old, new):
        ops = []
        i = 0
        while i < len(new):
            run = 0
            while i + run < len(new) and new[i + run] == 0:
                run += 1
            if run >= 20:
                run = min(run, 51)
                ops.append((18, run - 20, 5))
            elif run >= 4:
                run = min(run, 19)
                ops.append((17, run - 4, 4))
            else:
                run = 1
                ops.append(((old[i] - new[i]) % 17, 0, 0))
            i += run
        lens = huff_lengths(count(o[0] for o in ops), 20)
        codes = huff_codes(lens)
        for n in lens:
            self.w.put(n, 4)
        for sym, val, n in ops:
            self.w.put(*codes[sym])
            self.w.put(val, n)

    def block(self, kind, data):
        w = self.w
        w.put(kind, 3)
        w.put(len(data) >> 16, 8)
        w.put(len(data) & 0xFFFF, 16)
        if kind == self.RAW:
            w.put(0, 16 - w.count % 16)
            self.flush()
            self.out += struct.pack("<III", *self.r) + pad(data, 2)
            return self
        items = []
        for t in lz77(data, (1 << self.window) - 3, 257):
            if isinstance(t, int):
                items.append((t, None, 0, 0))
                continue
            length, dist = t
            if dist == self.r[0]:
                slot, value, extra = 0, 0, 0
            else:
                self.r = [dist, self.r[0], self.r[1]]
                slot = max(s for s, (b, _e) in enumerate(self.slots) if b <= dist + 2)
                base, extra = self.slots[slot]
                value = dist + 2 - base
            head = min(length - 2, 7)
            foot = length - 9 if head == 7 else None
            items.append((256 + slot * 8 + head, foot, value, extra))
        main = huff_lengths(count(i[0] for i in items), len(self.main))
        length = huff_lengths(count(i[1] for i in items if i[1] is not None), 249)
        if kind == self.ALIGNED:
            for _i in range(8):
                w.put(3, 3)
        self.put_lens(self.main[:256], main[:256])
        self.put_lens(self.main[256:], main[256:])
        self.put_lens(self.length, length)
        self.main, self.length = main, length
        mcodes, lcodes = huff_codes(main), huff_codes(length)
        for sym, foot, value, extra in items:
            w.put(*mcodes[sym])
            if foot is not None:
                w.put(*lcodes[foot])
            if kind == self.ALIGNED and extra >= 3:
                w.put(value >> 3, extra - 3)
                w.put(value & 7, 3)     # every aligned code has length 3
            else:
                w.put(value, extra)
        return self

    def finish(self):
        self.flush()
        return self.out


def lzx_type(window):
    return 3 | window << 8


@seed("cab.valid__stored-two-folders-reserve-and-links")
def _():
    a, b = b"first file", b"second file body"
    return cab([(0, [(a + b[:6], 16), (b[6:], 10)]), (0, [(b"folder two", 10)])],
               [(b"a.txt", len(a), 0, 0, 0x20), (b"dir\\b.txt", len(b), len(a), 0, 0x21),
                ("\u00fcn\u00ef.txt".encode(), 10, 0, 1, 0xA0)],
               hres=b"header-reserve", fres=4, dres=3,
               prev=(b"prev.cab", b"Disk 0"), nxt=(b"next.cab", b"Disk 2"))


@seed("cab.valid__mszip-dictionary-across-blocks")
def _():
    data = (TEXT * 300)[:34000]
    return cab([(1, mszip(data))],
               [(b"head.txt", 100, 0, 0, 0x20), (b"span.txt", 33000, 100, 0, 0x20),
                (b"tail.txt", 900, 33100, 0, 0x27)])


@seed("cab.valid__lzx-verbatim-e8-translation")
def _():
    code = b"".join(b"\x55\x8b\xec\xe8" + struct.pack("<i", i * 40 - 100) + b"\x5d\xc3"
                    for i in range(40))
    data = code + TEXT * 3
    z = LZX(15, e8=len(data)).block(LZX.VERBATIM, data)
    return cab([(lzx_type(15), [(z.finish(), len(data))])],
               [(b"prog.exe", len(code), 0, 0, 0x40),
                (b"readme.txt", len(data) - len(code), len(code), 0, 0x20)])


@seed("cab.valid__lzx-raw-aligned-verbatim-blocks")
def _():
    raw = bytes(range(101))
    mid = TEXT * 3 + bytes(range(64, 128)) + TEXT
    last = TEXT[::-1] * 2
    z = LZX(17)
    z.block(LZX.RAW, raw).block(LZX.ALIGNED, mid).block(LZX.VERBATIM, last)
    size = len(raw) + len(mid) + len(last)
    return cab([(lzx_type(17), [(z.finish(), size)])],
               [(b"raw.bin", len(raw), 0, 0, 0x20),
                (b"rest.bin", size - len(raw), len(raw), 0, 0x20)])


@seed("cab.boundary__mszip-full-block-plus-one")
def _():
    data = b"\0" * 32767 + b"AB"
    return cab([(1, mszip(data))],
               [(b"empty", 0, 0, 0, 0x20), (b"max-1", 32767, 0, 0, 0x20),
                (b"last-of-block", 1, 32767, 0, 0x20),
                (b"first-of-next", 1, 32768, 0, 0x20),
                (b"empty-end", 0, 32769, 0, 0x20)])


@seed("cab.boundary__lzx-window21-max-match-max-reserve")
def _():
    data = b"a" * (1 + 257 * 3) + b"b" + b"a" * 256
    z = LZX(21, e8=0x7FFFFFFF).block(LZX.VERBATIM, data)
    return cab([(lzx_type(21), [(z.finish(), len(data))])],
               [(b"n" * 255, len(data), 0, 0, 0xFFFF)],
               hres=b"", fres=255, dres=255)


@seed("cab.semantic__bad-checksum-overlap-continued-folder")
def _():
    data = b"0123456789abcdef"
    return cab([(0, [(data, 16)]), (0, [(b"xyz", 3)])],
               [(b"whole", 16, 0, 0, 0x20), (b"overlap", 10, 4, 0, 0x20),
                (b"too-long", 50, 8, 0, 0x20), (b"from-prev", 3, 0, 0xFFFD, 0x20),
                (b"to-next", 3, 0, 0xFFFE, 0x20)],
               delta=0x01010101, total=60)


@seed("cab.malformed__lzx-oversubscribed-pretree")
def _():
    w = LZX(16)
    w.block(LZX.VERBATIM, TEXT)
    w.w.put(LZX.ALIGNED, 3)
    w.w.put(200, 24)
    for _i in range(8):
        w.w.put(3, 3)
    for _i in range(20):
        w.w.put(1, 4)
    w.w.put(0x123456789ABCDEF, 64)
    return cab([(lzx_type(16), [(w.finish(), len(TEXT) + 200)])],
               [(b"good-part", len(TEXT), 0, 0, 0x20),
                (b"bad-part", 200, len(TEXT), 0, 0x20)])


@seed("cab.truncated__mszip-second-data-block")
def _():
    noise = bytes((i * i * 31 + i * 7) >> 3 & 255 for i in range(600))
    data = b"\x11" * 32768 + noise
    full = cab([(1, mszip(data))],
               [(b"one", 32768, 0, 0, 0x20), (b"two", 600, 32768, 0, 0x20)])
    return full[:-60]


@seed("cab.oversized__data-block-count-and-file-size")
def _():
    z = LZX(20).block(LZX.VERBATIM, TEXT)
    return cab([(lzx_type(20), [(z.finish(), len(TEXT))])],
               [(b"small", 10, 0, 0, 0x20), (b"huge", 0x7FFF0000, 10, 0, 0x20)],
               ndata=0xFFFF, total=0xFFFFFFFF)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: %s OUTPUT_DIRECTORY" % sys.argv[0])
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


if __name__ == "__main__":
    main()
```