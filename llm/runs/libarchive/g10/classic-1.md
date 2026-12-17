```python
#!/usr/bin/env python3
"""Generate deterministic seed files for fuzzing libarchive's readers."""
import base64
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


def u16(v):
    return struct.pack("<H", v & 0xFFFF)


def u32(v):
    return struct.pack("<I", v & 0xFFFFFFFF)


def u64(v):
    return struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF)


def pad(data, n):
    return data + b"\0" * (-len(data) % n)


TEXT = (b"The quick brown fox jumps over the lazy dog. "
        b"Pack my box with five dozen liquor jugs. "
        b"The quick brown cat jumps over the lazy fox again and again.\n")
MTIME = 1700000000


# ------------------------------------------------------------ Huffman / LZ

def lz_tokens(data, start, end, maxlen):
    """Greedy LZ77: literals are ints, matches are (length, distance)."""
    out = []
    i = start
    while i < end:
        best, best_d = 0, 0
        for d in range(1, min(i, 2000) + 1):
            n = 0
            while n < maxlen and i + n < end and data[i + n] == data[i + n - d]:
                n += 1
            if n > best:
                best, best_d = n, d
        if best >= 3:
            out.append((best, best_d))
            i += best
        else:
            out.append(data[i])
            i += 1
    return out


def complete(symbols, size):
    """Code lengths of a complete prefix code with at least two symbols."""
    used = set(symbols)
    filler = 0
    while len(used) < 2:
        used.add(filler)
        filler += 1
    m = len(used)
    k = (m - 1).bit_length()
    short = (1 << k) - m
    lens = [0] * size
    for j, s in enumerate(sorted(used)):
        lens[s] = k - 1 if j < short else k
    return lens


def codes(lens):
    out = {}
    code = 0
    for bits in range(1, max(lens) + 1):
        for s, n in enumerate(lens):
            if n == bits:
                out[s] = format(code, "0%db" % bits)
                code += 1
        code <<= 1
    return out


def bits(value, n):
    return format(value, "0%db" % n) if n else ""


def bits_to_bytes(s):
    s += "0" * (-len(s) % 8)
    return bytes(int(s[i:i + 8], 2) for i in range(0, len(s), 8))


# ------------------------------------------------------------ tar

USTAR = b"ustar\x0000"
GNU = b"ustar  \0"


def base256(v, n):
    if v < 0:
        return (v + (1 << (8 * n))).to_bytes(n, "big")
    b = bytearray(v.to_bytes(n, "big"))
    b[0] |= 0x80
    return bytes(b)


def tar_hdr(name, size=0, typ=b"0", mode=0o644, uid=1000, gid=1000,
            mtime=MTIME, link=b"", magic=USTAR, major=0, minor=0,
            prefix=b"", raw=None, sum_delta=0):
    h = bytearray(512)

    def put(off, val):
        h[off:off + len(val)] = val

    put(0, name[:100])
    put(100, b"%07o\0" % mode)
    put(108, b"%07o\0" % uid)
    put(116, b"%07o\0" % gid)
    put(124, b"%011o\0" % size)
    put(136, b"%011o\0" % mtime)
    put(156, typ)
    put(157, link[:100])
    if magic:
        put(257, magic)
        put(265, b"user")
        put(297, b"user")
        put(329, b"%07o\0" % major)
        put(337, b"%07o\0" % minor)
        put(345, prefix[:155])
    for off, val in (raw or {}).items():
        put(off, val)
    h[148:156] = b" " * 8
    h[148:156] = b"%06o\0 " % (sum(h) + sum_delta)
    return bytes(h)


def tar_entry(name, data=b"", **kw):
    return tar_hdr(name, len(data), **kw) + pad(data, 512)


TAR_END = b"\0" * 1024


def pax_record(key, value):
    body = b" " + key + b"=" + value + b"\n"
    n = len(body)
    while len(str(n)) + len(body) != n:
        n = len(str(n)) + len(body)
    return str(n).encode() + body


def pax(records, typ=b"x"):
    body = b"".join(pax_record(k, v) for k, v in records)
    return tar_entry(b"PaxHeaders/entry", body, typ=typ)


def gnu_sparse():
    blocks = [(i * 2048, 512) for i in range(5)] + [(10240, 100)]

    def enc(items):
        return b"".join(b"%011o\0%011o\0" % b for b in items)

    data = b"".join(bytes([65 + i]) * n for i, (_, n) in enumerate(blocks))
    raw = {345: b"%011o\0" % MTIME, 357: b"%011o\0" % MTIME,
           386: enc(blocks[:4]), 482: b"\x01", 483: b"%011o\0" % 10340}
    h = tar_hdr(b"sparse.bin", len(data), typ=b"S", magic=GNU, raw=raw)
    return h + pad(enc(blocks[4:]), 512) + pad(data, 512)


@seed("tar.valid__ustar-prefix-links-devices")
def _():
    return (tar_entry(b"dir/", typ=b"5", mode=0o755)
            + tar_entry(b"file.txt", TEXT, prefix=b"dir/with/a/prefix")
            + tar_entry(b"hard", typ=b"1", link=b"dir/with/a/prefix/file.txt")
            + tar_entry(b"soft", typ=b"2", link=b"file.txt", mode=0o777)
            + tar_entry(b"chr", typ=b"3", major=1, minor=3)
            + tar_entry(b"blk", typ=b"4", major=8, minor=1)
            + tar_entry(b"fifo", typ=b"6")
            + tar_entry(b"contiguous", b"abc", typ=b"7") + TAR_END)


@seed("tar.valid__gnu-longname-longlink-old-sparse")
def _():
    name = b"long/" + b"n" * 140
    link = b"target/" + b"t" * 130
    return (tar_entry(b"volume-label", typ=b"V", magic=GNU)
            + tar_entry(b"././@LongLink", link + b"\0", typ=b"K", magic=GNU)
            + tar_entry(b"././@LongLink", name + b"\0", typ=b"L", magic=GNU)
            + tar_entry(name, typ=b"2", link=link, magic=GNU)
            + gnu_sparse()
            + tar_entry(b"after", b"tail", magic=GNU) + TAR_END)


@seed("tar.valid__pax-sparse10-xattr-acl")
def _():
    smap = pad(b"2\n0\n5\n1024\n7\n", 512)
    recs = [
        (b"GNU.sparse.major", b"1"), (b"GNU.sparse.minor", b"0"),
        (b"GNU.sparse.name", b"real-name.bin"),
        (b"GNU.sparse.realsize", b"1031"),
    ]
    meta = [
        (b"hdrcharset", b"BINARY"), (b"path", b"pax/\xc3\xa9t\xc3\xa9.txt"),
        (b"mtime", b"1700000000.123456789"), (b"atime", b"1700000001.5"),
        (b"ctime", b"-1.25"), (b"LIBARCHIVE.creationtime", b"1600000000.1"),
        (b"uid", b"3000000"), (b"uname", b"user"),
        (b"SCHILY.dev", b"2049"), (b"SCHILY.ino", b"77"),
        (b"SCHILY.nlink", b"2"), (b"SCHILY.fflags", b"nodump"),
        (b"SCHILY.acl.access",
         b"user::rw-,user:lp:r--:71,group::r--,mask::r--,other::r--"),
        (b"SCHILY.acl.default", b"user::rwx,group::r-x,other::---"),
        (b"SCHILY.xattr.user.raw", b"value\0binary"),
        (b"LIBARCHIVE.xattr.user.b%2564", base64.b64encode(b"encoded value")),
    ]
    return (pax([(b"comment", b"global"), (b"gname", b"user")], b"g")
            + pax(meta) + tar_entry(b"short", b"hello pax\n")
            + pax(recs) + tar_entry(b"GNUSparseFile.0/x",
                                    smap + b"HELLO" + b"SPARSE!")
            + TAR_END)


@seed("tar.valid__macext-solaris-acl-concatenated-v7")
def _():
    finder = b"TEXTttxt" + b"\0" * 24
    rsrc = b"resource"
    ad = (struct.pack(">II16sH", 0x00051607, 0x00020000, b"Mac OS X        ", 2)
          + struct.pack(">III", 9, 50, len(finder))
          + struct.pack(">III", 2, 50 + len(finder), len(rsrc))
          + finder + rsrc)
    acl = b"1000005\0user::rw-,user:lp:--x:71,group::r--,mask:rw-,other:r--\0"
    nfs = (b"3000003\0owner@:rwxp--aARWcCos:-------:allow,"
           b"group@:r-x---a-R-c--s:-------:allow,"
           b"everyone@:r-x---a-R-c--s:-------:allow\0")
    first = (tar_entry(b"d/._file", ad) + tar_entry(b"d/file", b"data fork")
             + tar_entry(b"acl", acl, typ=b"A") + tar_entry(b"with-acl", b"x")
             + tar_entry(b"acl", nfs, typ=b"A") + tar_entry(b"with-nfs4", b"y"))
    second = (tar_entry(b"v7dir/", typ=b"\0", magic=b"")
              + tar_entry(b"v7dir/old", b"v7 data", typ=b"\0", magic=b""))
    return first + TAR_END + second + TAR_END


@seed("tar.boundary__base256-and-full-fields")
def _():
    return (tar_entry(b"a" * 100, prefix=b"p" * 155)
            + tar_entry(b"b" * 99, b"1", raw={
                108: base256((1 << 31) - 1, 8), 116: base256(1 << 32, 8),
                124: base256(1, 12), 136: base256(-1, 12)}, magic=GNU)
            + tar_entry(b"c", b"z" * 512, raw={
                100: b"77777777", 108: b"77777777", 136: b"777777777777"})
            + tar_entry(b"d", b"z" * 511, raw={
                136: base256((1 << 63) - 1, 12)}, magic=GNU)
            + tar_entry(b"e", b"z" * 513) + TAR_END)


@seed("tar.boundary__pax-sparse01-int64-limits")
def _():
    top = (1 << 63) - 1
    return (pax([(b"GNU.sparse.size", str(top).encode()),
                 (b"GNU.sparse.numblocks", b"3"),
                 (b"GNU.sparse.name", b"s"),
                 (b"GNU.sparse.map", b"0,0,1,4,%d,0" % top)])
            + tar_entry(b"sparse01", b"DATA")
            + pax([(b"mtime", b"%d.999999999" % top),
                   (b"atime", b"-%d" % (top + 1)), (b"ctime", b"%d" % (top + 1)),
                   (b"uid", b"0"), (b"gid", b"%d" % top),
                   (b"linkpath", b""), (b"uname", b""), (b"size", b"0")])
            + tar_entry(b"limits") + TAR_END)


@seed("tar.semantic__pax-sparse00-contradictory-map")
def _():
    return (pax([(b"GNU.sparse.size", b"10"), (b"GNU.sparse.numblocks", b"9"),
                 (b"GNU.sparse.offset", b"4096"), (b"GNU.sparse.numbytes", b"6"),
                 (b"GNU.sparse.offset", b"2"), (b"GNU.sparse.numbytes", b"600")])
            + tar_entry(b"overlap", b"only twelve.")
            + pax([(b"size", b"3"), (b"path", b"first"), (b"path", b"second")])
            + tar_entry(b"size-differs", b"nine byte")
            + tar_entry(b"dir-with-data/", b"unexpected", typ=b"5")
            + tar_entry(b"bad-sum", b"x", sum_delta=1) + TAR_END)


@seed("tar.malformed__pax-broken-records")
def _():
    good = pax_record(b"path", b"good")
    bodies = [good + b"12 nonewline", b"9 noequal\n" + good,
              b"xx path=bad\n" + good, b"0 path=zero\n",
              good + b"18 SCHILY.xattr.=\n" + b"999 path=long\n",
              pax_record(b"GNU.sparse.map", b"1,,x,-5")
              + pax_record(b"SCHILY.acl.access", b"user:::::rwz,,bogus")
              + pax_record(b"LIBARCHIVE.xattr.%zz", b"!!!*")]
    out = b""
    for i, body in enumerate(bodies):
        out += tar_entry(b"PaxHeaders/x", body, typ=b"x")
        out += tar_entry(b"file%d" % i, b"body")
    return out + TAR_END


@seed("tar.truncated__gnu-sparse-extension-header")
def _():
    return tar_entry(b"first", b"ok", magic=GNU) + gnu_sparse()[:512 + 37]


@seed("tar.oversized__huge-pax-size-and-longname")
def _():
    return (tar_entry(b"small", b"ok", magic=GNU)
            + pax([(b"size", str(1 << 62).encode()),
                   (b"GNU.sparse.major", b"1"), (b"GNU.sparse.minor", b"0"),
                   (b"GNU.sparse.realsize", str(1 << 62).encode())])
            + tar_hdr(b"huge", 0, raw={124: base256(1 << 62, 12)})
            + pad(b"99999999\n0\n4611686018427387904\n", 512)
            + tar_hdr(b"././@LongLink", 0o3777777, typ=b"L", magic=GNU))


# ------------------------------------------------------------ cpio

def newc(name, data=b"", mode=0o100644, ino=1, nlink=1, crc=False,
         check=None, filesize=None, namesize=None, rdev=(0, 0)):
    name += b"\0"
    if check is None:
        check = sum(data) if crc else 0
    vals = [ino, mode, 1000, 1000, nlink, MTIME,
            len(data) if filesize is None else filesize, 8, 1, rdev[0], rdev[1],
            len(name) if namesize is None else namesize, check & 0xFFFFFFFF]
    h = (b"070702" if crc else b"070701") + b"".join(b"%08X" % v for v in vals)
    return pad(h + name, 4) + pad(data, 4)


def odc(name, data=b"", mode=0o100644, ino=1, nlink=1):
    name += b"\0"
    return (b"070707" + b"%06o%06o%06o%06o%06o%06o%06o%011o%06o%011o"
            % (1, ino, mode, 1000, 1000, nlink, 0, MTIME, len(name), len(data))
            + name + data)


def afio(name, data=b"", mode=0o100644, ino=1):
    name += b"\0"
    return (b"070727" + b"%08x%016xm%06o%08x%08x%08x%08x%016xn%04x%04x%04xs%016x:"
            % (1, ino, mode, 1000, 1000, 1, 0, MTIME, len(name), 0, 0, len(data))
            + name + data)


def binary(name, data=b"", mode=0o100644, ino=1, uid=1000, mtime=MTIME,
           endian="<", nlink=1):
    name += b"\0"
    h = struct.pack(endian + "13H", 0o070707, 1, ino, mode, uid, uid, nlink, 0,
                    mtime >> 16, mtime & 0xFFFF, len(name),
                    len(data) >> 16, len(data) & 0xFFFF)
    return h + pad(name, 2) + pad(data, 2)


TRAILER = b"TRAILER!!!"


@seed("cpio.valid__newc-crc-hardlinks-symlink")
def _():
    return pad(newc(b"dir", mode=0o40755, ino=2, nlink=2)
               + newc(b"dir/one", ino=3, nlink=2)
               + newc(b"dir/two", TEXT, ino=3, nlink=2)
               + newc(b"link", b"dir/two", mode=0o120777, ino=4)
               + newc(b"null", mode=0o20666, ino=5, rdev=(1, 3))
               + newc(b"summed", TEXT, ino=6, crc=True)
               + newc(TRAILER, mode=0, ino=0), 512)


@seed("cpio.valid__odc-and-afio-large")
def _():
    return (odc(b"odc-file", TEXT, ino=1) + odc(b"lnk", b"odc-file", 0o120777, 2)
            + afio(b"afio-file", b"large ascii header", ino=3)
            + afio(b"afio-dir", mode=0o40755, ino=4)
            + odc(TRAILER, mode=0, ino=0))


@seed("cpio.boundary__old-binary-le-field-limits")
def _():
    return (binary(b"", b"", ino=0, uid=0, mtime=0)
            + binary(b"a", b"1", ino=65535, uid=65535, mtime=0x7FFFFFFF,
                     nlink=65535)
            + binary(b"ab", b"22", ino=65534, uid=65534, mtime=0x80000000)
            + binary(b"n" * 255, b"333", ino=1, mtime=0xFFFFFFFF)
            + binary(TRAILER, mode=0, ino=0))


@seed("cpio.semantic__rpm-wrapped-wrong-crc")
def _():
    lead = pad(b"\xed\xab\xee\xdb\x03\x00\x00\x00\x00\x01seed-1.0-1", 96)
    section = (b"\x8e\xad\xe8\x01\0\0\0\0" + struct.pack(">II", 1, 8)
               + struct.pack(">IIII", 1000, 6, 0, 1) + b"seed\0\0\0\0")
    body = (newc(b"bad-sum", TEXT, crc=True, check=0x12345678, ino=7, nlink=2)
            + newc(b"same-inode", b"other contents", ino=7, nlink=2)
            + newc(b"dir-with-data", b"data", mode=0o40755, ino=8)
            + newc(TRAILER, mode=0, ino=0))
    return lead + section + section + body


@seed("cpio.malformed__newc-garbage-resync")
def _():
    broken = bytearray(newc(b"broken", b"data"))
    broken[54:62] = b"00ZZ-1 x"
    return (newc(b"first", b"one") + b"garbage 07070 0707 070701 junk!!"
            + bytes(broken) + newc(b"recovered", b"two", ino=9)
            + newc(TRAILER, mode=0, ino=0))


@seed("cpio.truncated__old-binary-be-symlink-body")
def _():
    good = binary(b"file", TEXT, endian=">")
    link = binary(b"link", b"a/long/symlink/target", 0o120777, 2, endian=">")
    return good + link[:-11]


@seed("cpio.oversized__newc-symlink-and-name-size")
def _():
    return (newc(b"ok", b"ok")
            + newc(b"link", b"short", mode=0o120777, ino=2, filesize=0x100000)
            + newc(b"name", b"", ino=3, namesize=0x100000, filesize=0xFFFFFFFF))


# ------------------------------------------------------------ ar

AR = b"!<arch>\n"


def ar_hdr(name, size, mode=b"100644", mtime=b"1700000000", uid=b"1000",
           end=b"`\n"):
    if isinstance(size, int):
        size = b"%d" % size
    return (name.ljust(16) + mtime.ljust(12) + uid.ljust(6) + uid.ljust(6)
            + mode.ljust(8) + size.ljust(10) + end)


def ar_member(name, data, **kw):
    return ar_hdr(name, len(data), **kw) + data + b"\n" * (len(data) % 2)


AR_TABLE = b"a_very_long_member_name.o/\nanother_quite_long_name.o/\n"


@seed("ar.valid__gnu-symtab-string-table")
def _():
    sym = struct.pack(">II", 1, 200) + b"main\0"
    return (AR + ar_member(b"/", sym) + ar_member(b"//", AR_TABLE)
            + ar_member(b"/0", b"object one") + ar_member(b"/27", b"odd")
            + ar_member(b"short.o/", b"short member"))


@seed("ar.boundary__bsd-inline-name-lengths")
def _():
    return (AR + ar_member(b"__.SYMDEF", b"\0" * 8)
            + ar_member(b"#1/20", b"__.SYMDEF SORTED\0\0\0\0" + b"\0" * 8)
            + ar_member(b"#1/1", b"x")
            + ar_member(b"#1/8", b"name-is8")
            + ar_member(b"#1/7", b"name-77" + b"B")
            + ar_member(b"sixteen-chars-ab", b"")
            + ar_member(b"max", b"1", mtime=b"999999999999", uid=b"999999",
                        mode=b"77777777"))


@seed("ar.semantic__gnu-name-offset-outside-table")
def _():
    return (AR + ar_member(b"//", AR_TABLE)
            + ar_member(b"/5", b"offset inside a name")
            + ar_member(b"/%d" % (len(AR_TABLE) - 1), b"offset of last byte")
            + ar_member(b"/4000", b"offset past the table"))


@seed("ar.malformed__bad-numbers-and-trailer")
def _():
    return (AR + ar_member(b"ok.o/", b"ok")
            + ar_member(b"odd.o/", b"data", mode=b"9z8", mtime=b"-12x",
                        uid=b"abc")
            + ar_member(b"a/b/c", b"slashes")
            + ar_hdr(b"bad.o/", 4, end=b"'\n") + b"data")


@seed("ar.truncated__inside-string-table")
def _():
    return (AR + ar_member(b"/", b"\0\0\0\0")
            + ar_member(b"//", AR_TABLE)[:60 + 31])


@seed("ar.oversized__bsd-name-and-member-size")
def _():
    return (AR + ar_member(b"#1/4", b"nameDATA")
            + ar_hdr(b"#1/1048576", b"9999999999") + b"partial name")


# ------------------------------------------------------------ mtree

@seed("mtree.valid__bsd-nested-set-digests")
def _():
    return b"""#mtree
# comment line
/set type=file uid=0 gid=0 mode=0644 nlink=1 uname=user gname=user
.               type=dir mode=0755 time=1700000000.5
    seed\\040space  size=3 time=1700000000.123456789 \\
                cksum=1234 flags=nodump \\
                md5digest=d41d8cd98f00b204e9800998ecf8427e
    seed-hash   size=0 sha1digest=da39a3ee5e6b4b0d3255bfef95601890afd80709 \\
                sha256digest=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 \\
                rmd160digest=9c1185a5c5e9fc54612808977ee8f548b2258d31
    seed-link   type=link link=seed\\040space mode=0777
    sub         type=dir mode=u=rwx,go=rx
        seed-fifo   type=fifo optional
        seed-chr    type=char device=linux,1,3
        seed-blk    type=block device=0x801
    ..
/unset uid gid
    seed-last   nochange contents=seed-missing-contents
..
"""


@seed("mtree.valid__path-last-without-signature")
def _():
    return b"""type=dir mode=0755 uid=0 gid=0 ./seed-root
type=file mode=0644 size=12 time=1700000000.0 ./seed-root/file-a
type=link mode=0777 link=file-a ./seed-root/link-b
type=char mode=0600 device=netbsd,4,64 ./seed-root/tty
type=block mode=0600 device=freebsd,13,65538 ./seed-root/disk
type=file inode=42 resdevice=native,8,1 nlink=2 ./seed-root/hard
type=socket mode=0700 ./seed-root/sock
"""


@seed("mtree.boundary__numeric-and-escape-limits")
def _():
    return b"""#mtree v2.0
./seed-zero type=file size=0 uid=0 gid=0 mode=0 time=0 nlink=0
./seed-max type=file size=9223372036854775807 uid=9223372036854775807 mode=07777
./seed-over type=file size=9223372036854775808 gid=-9223372036854775808 mode=010000
./seed-time type=file time=9223372036854775807.999999999
./seed-time2 type=file time=-9223372036854775808.1000000000
./seed\\000nul\\377\\400\\a\\b\\f\\n\\r\\s\\t\\v\\\\end type=file
./seed-dev type=char device=native,4294967295,4294967295
./seed-dev2 type=char device=bsdos,255,15,255
"""


@seed("mtree.semantic__duplicate-and-contradictory-entries")
def _():
    return b"""#mtree
./seed-dup type=file size=10 mode=0644
./seed-dup type=dir size=20 mode=0755
./seed-dup type=file size=30 link=elsewhere
./seed-hash type=file sha1digest=da39 md5=zz398cd98f00b204e9800998ecf8427e
./seed-hash2 type=file sha512=00 sha384digest=0011223344
./seed-dev type=file device=linux,1,3 contents=./seed-dup
..
..
seed-above type=dir
..
..
seed-end type=file size=5 size=6
"""


@seed("mtree.malformed__bad-keywords-then-bad-directive")
def _():
    return b"""#mtree
/set type=file =novalue mode=
./seed-a type=banana mode=99x uid=abc
./seed-b unknownkey=1 size time=.5.5 link
./seed-c type=char device=linux,1 resdevice=nosuch,1,2
./seed-d type=block device=sunos,,,
./seed\\9bad\\x type=file mode=u+q flags=
/unset
/bogus type=file
./seed-e type=file
"""


@seed("mtree.truncated__line-continuation")
def _():
    return (b"#mtree\n/set type=file uid=0\n./seed-a size=1 mode=0644\n"
            b"./seed-b size=2 \\\n    time=1700000000.0 \\\n    sha256digest=e3b0c4"
            b"4298fc1c \\")


@seed("mtree.oversized__overflowing-sizes-and-long-value")
def _():
    return (b"#mtree\n./seed-a type=file size=99999999999999999999999999 "
            b"nlink=4294967296 inode=0xffffffffffffffffffff\n"
            b"./seed-b type=char device=" + b"9" * 40 + b"\n"
            b"./seed-c type=char device=native" + b",1" * 60 + b"\n"
            b"./seed-d type=link link=" + b"l" * 1500 + b"\n"
            + b"./" + b"d/" * 400 + b"deep type=file size=0777777777777777777777777\n")


# ------------------------------------------------------------ warc

def warc(rtype, body=b"", uri=None, length=None, version=b"1.0", extra=(),
         date=b"2024-01-15T12:00:00Z", n=1):
    lines = [b"WARC/" + version, b"WARC-Type: " + rtype]
    if uri is not None:
        lines.append(b"WARC-Target-URI: " + uri)
    if date is not None:
        lines.append(b"WARC-Date: " + date)
    lines.append(b"WARC-Record-ID: <urn:uuid:00000000-0000-4000-8000-%012d>" % n)
    lines.extend(extra)
    if length is None:
        length = b"%d" % len(body)
    lines.append(b"Content-Length: " + length)
    return b"\r\n".join(lines) + b"\r\n\r\n" + body + b"\r\n\r\n"


HTTP = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\n"
        b"\r\n<html></html>")


@seed("warc.valid__warcinfo-request-response")
def _():
    return (warc(b"warcinfo", b"software: seed/1.0\r\nformat: WARC File Format 1.0\r\n",
                 extra=[b"Content-Type: application/warc-fields",
                        b"WARC-Filename: seed.warc"])
            + warc(b"request", b"GET /a/index.html HTTP/1.1\r\n\r\n",
                   b"http://example.com/a/index.html", n=2)
            + warc(b"response", HTTP, b"http://example.com/a/index.html", n=3,
                   extra=[b"Content-Type: application/http;msgtype=response",
                          b"Last-Modified: 2023-06-01T01:02:03Z"])
            + warc(b"response", HTTP, b"https://example.com/dir/", n=4))


@seed("warc.valid__resource-schemes-mixed-versions")
def _():
    return (warc(b"resource", b"local file", b"file:///srv/data/one.txt",
                 version=b"0.18")
            + warc(b"metadata", b"via: none\r\n", b"file:///srv/data/one.txt",
                   version=b"0.18", n=2)
            + warc(b"resource", TEXT, b"ftp://example.com/pub/two.txt", n=3,
                   version=b"0.17", extra=[b"Last-Modified: 2020-02-29T23:59:59Z"])
            + warc(b"conversion", b"converted", b"http://example.com/c", n=4)
            + warc(b"continuation", b"more", b"http://example.com/c", n=5,
                   extra=[b"WARC-Segment-Number: 2"])
            + warc(b"resource", b"last", b"urn://host/three", n=6))


@seed("warc.boundary__empty-bodies-short-uris-dates")
def _():
    return (warc(b"resource", b"", b"http://h/a", date=b"1970-01-01T00:00:00Z")
            + warc(b"resource", b"1", b"file:///", date=b"2038-01-19T03:14:08Z", n=2)
            + warc(b"resource", b"1", b"a://", date=b"9999-12-31T23:59:60Z", n=3)
            + warc(b"resource", b"", b"http://h", date=b"1900-01-01T00:00:00Z", n=4)
            + warc(b"resource", b"22", b"http://h/" + b"u" * 1100, n=5)
            + warc(b"resource", b"", b"file:///z", length=b"0000000000", n=6))


@seed("warc.semantic__conflicting-length-headers")
def _():
    return (warc(b"resource", b"0123456789", b"http://example.com/dup",
                 extra=[b"Content-Length: 10", b"WARC-Type: metadata",
                        b"WARC-Target-URI: file:///other"], length=b"4")
            + warc(b"response", HTTP, b"http://example.com/short", n=2,
                   extra=[b"Last-Modified: 2099-02-30T00:00:00Z"],
                   length=b"%d" % (len(HTTP) - 9))
            + warc(b"resource", b"unreached", b"file:///srv/x", n=3))


@seed("warc.malformed__bad-uri-date-and-line-endings")
def _():
    return (warc(b"nonsense", b"skip me", b"no-scheme-here")
            + warc(b"resource", b"abc", b"http://exa mple.com/with space", n=2)
            + warc(b"resource", b"abc", b"://missing/scheme", n=3)
            + warc(b"resource", b"abc", b"file:///bad-date", n=4,
                   date=b"2024-13-45T99:99:99Z")
            + warc(b"resource", b"abc", b"file:///x", n=5).replace(b"\r\n", b"\n"))


@seed("warc.truncated__inside-response-body")
def _():
    full = warc(b"response", HTTP + TEXT, b"http://example.com/cut.html", n=2)
    return warc(b"warcinfo", b"software: seed\r\n") + full[:-70]


@seed("warc.oversized__int64-content-length")
def _():
    return (warc(b"resource", b"ok", b"file:///srv/ok")
            + warc(b"revisit", b"", b"http://example.com/r", n=2,
                   extra=[b"WARC-Profile: identical-payload-digest"])
            + warc(b"resource", b"tiny", b"file:///srv/huge", n=3,
                   length=b"9223372036854775807"))


# ------------------------------------------------------------ lha

def crc16(data):
    crc = 0
    for b in data:
        crc ^= b
        for _i in range(8):
            crc = (crc >> 1) ^ (0xA001 if crc & 1 else 0)
    return crc


def lzh(data, window_bits=13):
    """One-block encoder for -lh5- (13), -lh6- (15) and -lh7- (16)."""
    pbit = 5 if window_bits >= 15 else 4
    tokens = lz_tokens(data, 0, len(data), 256)
    csyms, psyms = [], []
    for t in tokens:
        if isinstance(t, tuple):
            csyms.append(t[0] - 3 + 256)
            psyms.append((t[1] - 1).bit_length())
        else:
            csyms.append(t)
    clens = complete(csyms, 510)
    n = max(i for i, v in enumerate(clens) if v) + 1
    seq = []
    i = 0
    while i < n:
        if clens[i]:
            seq.append((clens[i] + 2, ""))
            i += 1
            continue
        run = 1
        while clens[i + run] == 0:
            run += 1
        i += run
        if run >= 20:
            seq.append((2, bits(run - 20, 9)))
        else:
            if run == 19:
                seq.append((0, ""))
                run = 18
            if run >= 3:
                seq.append((1, bits(run - 3, 4)))
            else:
                seq.extend([(0, "")] * run)
    plens = complete([s for s, _x in seq], 19)
    pn = max(3, max(i for i, v in enumerate(plens) if v) + 1)
    out = [bits(len(tokens), 16), bits(pn, 5)]
    for i in range(pn):
        out.append(bits(plens[i], 3))
        if i == 2:
            out.append("00")
    pcodes = codes(plens)
    out.append(bits(n, 9))
    out.extend(pcodes[s] + x for s, x in seq)
    if len(set(psyms)) < 2:
        out.append(bits(0, pbit) + bits(psyms[0] if psyms else 0, pbit))
        dcodes = {s: "" for s in psyms}
    else:
        dlens = complete(psyms, window_bits + 1)
        dn = max(i for i, v in enumerate(dlens) if v) + 1
        out.append(bits(dn, pbit))
        out.extend(bits(v, 3) for v in dlens[:dn])
        dcodes = codes(dlens)
    ccodes = codes(clens)
    for t in tokens:
        if isinstance(t, tuple):
            d = t[1] - 1
            s = d.bit_length()
            out.append(ccodes[t[0] + 253] + dcodes[s])
            if s > 1:
                out.append(bits(d - (1 << (s - 1)), s - 1))
        else:
            out.append(ccodes[t])
    return bits_to_bytes("".join(out))


DOSTIME = u16(12 << 11) + u16((44 << 9) | (1 << 5) | 15)


def lha0(name, method, comp, data, unix=True):
    h = (method + u32(len(comp)) + u32(len(data)) + DOSTIME + b"\x20\x00"
         + bytes([len(name)]) + name + u16(crc16(data)))
    if unix:
        h += b"U\0" + u32(MTIME) + u16(0o100644) + u16(1000) + u16(1000)
    return bytes([len(h), sum(h) & 0xFF]) + h + comp


def ext_chain(exts, width):
    """Return (first size field, chained extension bytes)."""
    pack = u16 if width == 2 else u32
    sizes = [1 + len(d) + width for _t, d in exts] + [0]
    body = b"".join(bytes([t]) + d + pack(sizes[i + 1])
                    for i, (t, d) in enumerate(exts))
    return pack(sizes[0]), body


def lha1(name, method, comp, data, exts=(), first=None):
    size0, chain = ext_chain(list(exts), 2)
    h = (method + u32(len(comp) + len(chain)) + u32(len(data)) + DOSTIME
         + b"\x20\x01" + bytes([len(name)]) + name + u16(crc16(data)) + b"U"
         + (size0 if first is None else first))
    return bytes([len(h), sum(h) & 0xFF]) + h + chain + comp


def lha23(level, method, comp, data, exts=(), crc_xor=0, csize=None,
          osize=None, data_crc=None, total=None):
    width = 2 if level == 2 else 4
    size0, chain = ext_chain([(0, b"\0\0")] + list(exts), width)
    mid = (method + u32(len(comp) if csize is None else csize)
           + u32(len(data) if osize is None else osize) + u32(MTIME)
           + bytes([0x20, level])
           + u16(crc16(data) if data_crc is None else data_crc) + b"U")
    if level == 2:
        n = 2 + len(mid) + 2 + len(chain)
        if n & 0xFF == 0:
            chain += b"\0"
            n += 1
        h = bytearray(u16(n if total is None else total) + mid + size0 + chain)
        pos = 27
    else:
        n = 2 + len(mid) + 4 + 4 + len(chain)
        h = bytearray(u16(4) + mid + u32(n if total is None else total)
                      + size0 + chain)
        pos = 33
    h[pos:pos + 2] = u16(crc16(h) ^ crc_xor)
    return bytes(h) + comp


def filetime(t):
    return u64((t + 11644473600) * 10000000)


@seed("lha.valid__level0-lh0-level1-lh5")
def _():
    data = TEXT * 3
    return (lha0(b"stored.txt", b"-lh0-", TEXT, TEXT)
            + lha0(b"dos\\path.txt", b"-lz4-", b"dos", b"dos", unix=False)
            + lha1(b"packed.txt", b"-lh5-", lzh(data), data,
                   [(0x02, b"sub\xffdir\xff"), (0x50, u16(0o100600)),
                    (0x51, u16(100) + u16(1000)), (0x54, u32(MTIME))])
            + lha1(b"", b"-lhd-", b"", b"", [(0x02, b"empty\xff")]) + b"\0")


@seed("lha.valid__level2-lh6-level3-lh7-extensions")
def _():
    data = TEXT * 4 + bytes(range(64))
    a, b = lzh(data, 15), lzh(data, 16)
    times = filetime(MTIME - 9) + filetime(MTIME) + filetime(MTIME + 9)
    return (lha23(2, b"-lh6-", a, data,
                  [(0x01, b"six.txt"), (0x02, b"d\xff"), (0x3F, b"comment"),
                   (0x40, u16(0x21)), (0x41, times), (0x46, u32(932)),
                   (0x52, b"user"), (0x53, b"user")])
            + lha23(3, b"-lh7-", b, data,
                    [(0x44, "s\u00e9ven.txt".encode("utf-16-le")),
                     (0x45, "dir\uffff".encode("utf-16-le")),
                     (0x42, u64(len(b)) + u64(len(data))),
                     (0x50, u16(0o100755)), (0x51, u16(5) + u16(6))])
            + lha23(2, b"-lhd-", b"", b"",
                    [(0x02, b"link\xff"), (0x01, b"name|target"),
                     (0x50, u16(0o120777))]) + b"\0")


@seed("lha.boundary__max-name-and-65535-code-block")
def _():
    # A block of 65535 codes whose only symbol takes zero bits.
    one = bits_to_bytes(bits(65535, 16) + bits(0, 10) + bits(0, 9)
                        + bits(65, 9) + bits(0, 8))
    data = b"A" * 65535
    return (lha0(b"n" * 221, b"-lh0-", b"", b"", unix=False)
            + lha0(b"x", b"-lh0-", b"1", b"1")
            + lha23(2, b"-lh5-", one, data, [(0x01, b"a")])
            + lha23(2, b"-lh5-", b"", b"", [(0x01, b"empty"), (0x3F, b"")])
            + b"\0")


@seed("lha.semantic__level2-wrong-crcs-and-sizes")
def _():
    data = TEXT * 2
    comp = lzh(data)
    return (lha23(2, b"-lh5-", comp, data, [(0x01, b"bad-data-crc")],
                  data_crc=0x1234)
            + lha23(2, b"-lh5-", comp, data, [(0x01, b"size-too-big")],
                    osize=len(data) + 100)
            + lha23(2, b"-lh0-", b"stored", b"stored",
                    [(0x01, b"stored-mismatch"), (0x42, u64(6) + u64(3))])
            + lha23(2, b"-lh5-", comp, data, [(0x01, b"bad-header-crc")],
                    crc_xor=0x5555) + b"\0")


@seed("lha.malformed__oversubscribed-huffman-bad-extension")
def _():
    bad = bits_to_bytes(bits(4, 16) + bits(19, 5) + "001" * 3 + "00"
                        + "001" * 16 + "10" * 40)
    return (lha23(2, b"-lh5-", bad, b"four", [(0x01, b"bad-table")])
            + lha1(b"unknown-method", b"-lh9-", b"????", b"????",
                   [(0x41, b"short"), (0x99, b"unknown")])
            + lha1(b"bad-ext", b"-lh0-", b"data", b"data",
                   [(0x01, b"renamed")], first=u16(2)) + b"\0")


@seed("lha.truncated__level3-extension-header")
def _():
    full = lha23(3, b"-lh0-", TEXT, TEXT,
                 [(0x01, b"level3.txt"), (0x02, b"some\xffdir\xff"),
                  (0x53, b"user")])
    return lha0(b"ok", b"-lh0-", b"ok", b"ok") + full[:58]


@seed("lha.oversized__64bit-sizes-extension")
def _():
    comp = lzh(TEXT)
    return (lha0(b"ok", b"-lh0-", b"ok", b"ok")
            + lha23(2, b"-lh7-", comp, TEXT,
                    [(0x01, b"huge"),
                     (0x42, u64((1 << 63) - 1) + u64((1 << 63) - 1))],
                    csize=0xFFFFFFFF, osize=0xFFFFFFFF))


# ------------------------------------------------------------ cab

def cab_sum(data, value=0):
    n = len(data) // 4 * 4
    for i in range(0, n, 4):
        value ^= int.from_bytes(data[i:i + 4], "little")
    return value ^ int.from_bytes(data[n:], "big")


def cab(folders, files, reserve=None, prev=None, nxt=None, total=None,
        sum_xor=0, nblocks=None, nfiles=None):
    """folders: [(type, [(payload, uncompressed size)])]
    files: [(name, size, offset, folder index, attributes)]"""
    flags, opt, fres, dres = 0, b"", b"", b""
    if reserve:
        flags |= 4
        hres, fres, dres = reserve
        opt += u16(len(hres)) + bytes([len(fres), len(dres)]) + hres
    if prev:
        flags |= 1
        opt += prev[0] + b"\0" + prev[1] + b"\0"
    if nxt:
        flags |= 2
        opt += nxt[0] + b"\0" + nxt[1] + b"\0"
    entries = b"".join(
        u32(size) + u32(off) + u16(idx) + u16((44 << 9) | (1 << 5) | 15)
        + u16(12 << 11) + u16(attr) + name + b"\0"
        for name, size, off, idx, attr in files)
    files_at = 36 + len(opt) + len(folders) * (8 + len(fres))
    data_at = files_at + len(entries)
    ftable, body = b"", b""
    for ctype, blocks in folders:
        ftable += (u32(data_at + len(body))
                   + u16(len(blocks) if nblocks is None else nblocks)
                   + u16(ctype) + fres)
        for payload, size in blocks:
            tail = u16(len(payload)) + u16(size) + dres
            body += (u32(cab_sum(tail, cab_sum(payload)) ^ sum_xor)
                     + tail + payload)
    length = data_at + len(body)
    head = (b"MSCF" + u32(0) + u32(length if total is None else total) + u32(0)
            + u32(files_at) + u32(0) + b"\x03\x01" + u16(len(folders))
            + u16(len(files) if nfiles is None else nfiles) + u16(flags)
            + u16(0x1234) + u16(1 if prev else 0))
    return head + opt + ftable + entries + body


def mszip(data):
    blocks, history = [], b""
    for i in range(0, len(data), 32768):
        part = data[i:i + 32768]
        if history:
            c = zlib.compressobj(9, zlib.DEFLATED, -15, 9, 0, history)
        else:
            c = zlib.compressobj(9, zlib.DEFLATED, -15, 9)
        blocks.append((b"CK" + c.compress(part) + c.flush(), len(part)))
        history = part
    return blocks


class Lzx:
    """Small LZX encoder for a single CFDATA chunk (at most 32 KiB)."""
    SLOTS = {15: 30, 16: 32, 17: 34, 18: 36, 19: 38, 20: 42, 21: 50}

    def __init__(self, window_bits, e8_size=None):
        self.slots = self.SLOTS[window_bits]
        self.foot = [0 if i < 4 else min(i // 2 - 1, 17)
                     for i in range(self.slots)]
        self.base = [0]
        for f in self.foot[:-1]:
            self.base.append(self.base[-1] + (1 << f))
        self.main = [0] * (256 + 8 * self.slots)
        self.length = [0] * 249
        self.r = [1, 1, 1]
        self.s = "0" if e8_size is None else "1" + bits(e8_size, 32)

    def tree(self, old, new):
        seq, i = [], 0
        while i < len(new):
            run = 1
            while i + run < len(new) and new[i + run] == new[i]:
                run += 1
            delta = (old[i] - new[i]) % 17
            if new[i] == 0 and run >= 20:
                run = min(run, 51)
                seq.append((18, bits(run - 20, 5)))
            elif new[i] == 0 and run >= 4:
                run = min(run, 19)
                seq.append((17, bits(run - 4, 4)))
            elif run >= 4:
                run = min(run, 5)
                seq.append((19, bits(run - 4, 1)))
                seq.append((delta, ""))
            else:
                run = 1
                seq.append((delta, ""))
            i += run
        lens = complete([s for s, _x in seq], 20)
        table = codes(lens)
        self.s += "".join(bits(v, 4) for v in lens)
        self.s += "".join(table[s] + x for s, x in seq)

    def raw(self, data):
        data = pad(data, 2)
        self.s += "".join(bits(data[i + 1], 8) + bits(data[i], 8)
                          for i in range(0, len(data), 2))

    def block(self, kind, data, start, end):
        self.s += bits(kind, 3) + bits(end - start, 24)
        if kind == 3:
            self.s += "0" * (16 - len(self.s) % 16)
            self.raw(b"".join(u32(v) for v in self.r) + data[start:end])
            return
        items = []
        for t in lz_tokens(data, start, end, 257):
            if not isinstance(t, tuple):
                items.append((t, None, 0, 0))
                continue
            n, dist = t
            if dist == self.r[0]:
                slot, extra = 0, 0
            else:
                value = dist + 2
                slot = max(i for i in range(self.slots) if self.base[i] <= value)
                extra = value - self.base[slot]
                self.r = [dist, self.r[0], self.r[1]]
            sym = 256 + slot * 8 + min(n - 2, 7)
            items.append((sym, n - 9 if n >= 9 else None, self.foot[slot], extra))
        acodes = {}
        if kind == 2:
            alens = complete([x & 7 for _m, _l, f, x in items if f >= 3], 8)
            acodes = codes(alens)
            self.s += "".join(bits(v, 3) for v in alens)
        main = complete([i[0] for i in items], len(self.main))
        length = complete([i[1] for i in items if i[1] is not None], 249)
        self.tree(self.main[:256], main[:256])
        self.tree(self.main[256:], main[256:])
        self.tree(self.length, length)
        self.main, self.length = main, length
        mcodes, lcodes = codes(main), codes(length)
        out = []
        for sym, lsym, foot, extra in items:
            out.append(mcodes[sym])
            if lsym is not None:
                out.append(lcodes[lsym])
            if kind == 2 and foot >= 3:
                out.append(bits(extra >> 3, foot - 3) + acodes[extra & 7])
            else:
                out.append(bits(extra, foot))
        self.s += "".join(out)

    def finish(self):
        s = self.s + "0" * (-len(self.s) % 16)
        raw = bits_to_bytes(s)
        return b"".join(raw[i + 1:i + 2] + raw[i:i + 1]
                        for i in range(0, len(raw), 2))


@seed("cab.valid__stored-reserve-areas-two-folders")
def _():
    utf = "dir\\\u00e9t\u00e9.txt".encode()
    return cab([(0, [(TEXT, len(TEXT)), (b"second", 6)]), (0, [(b"folder2", 7)])],
               [(b"dir\\a.txt", 100, 0, 0, 0x20),
                (utf, len(TEXT) - 94, 100, 0, 0xA0),
                (b"b.exe", 7, 0, 1, 0x41)],
               reserve=(b"HEADER-RESERVE", b"FOLD", b"DATARSV"))


@seed("cab.valid__mszip-history-across-blocks")
def _():
    data = (TEXT * 250)[:32768 + 700]
    return cab([(1, mszip(data))],
               [(b"first.txt", 32000, 0, 0, 0x20),
                (b"crosses.txt", 1000, 32000, 0, 0x21),
                (b"tail.txt", len(data) - 33000, 33000, 0, 0x20)])


@seed("cab.valid__lzx-verbatim-aligned-uncompressed")
def _():
    data = (TEXT * 3 + bytes(range(90)) + b"ab" * 60 + TEXT[::-1] * 2
            + TEXT * 2)
    z = Lzx(15)
    z.block(1, data, 0, 400)
    z.block(3, data, 400, 455)
    z.block(2, data, 455, 800)
    z.block(1, data, 800, len(data))
    return cab([(3 | 15 << 8, [(z.finish(), len(data))])],
               [(b"one.bin", 500, 0, 0, 0x20),
                (b"two.bin", len(data) - 500, 500, 0, 0x20)])


@seed("cab.valid__lzx-window21-e8-translation-mixed-folders")
def _():
    code = b"".join(b"\x55\x8b\xec\xe8" + u32(i * 37) + b"\x5d\xc3"
                    for i in range(40))
    z = Lzx(21, e8_size=len(code))
    z.block(2, code, 0, len(code))
    return cab([(3 | 21 << 8, [(z.finish(), len(code))]),
                (1, mszip(TEXT)), (0, [(b"stored", 6)])],
               [(b"code.exe", len(code), 0, 0, 0x60),
                (b"zip.txt", len(TEXT), 0, 1, 0x20),
                (b"raw.txt", 6, 0, 2, 0x27)])


@seed("cab.boundary__mszip-full-block-and-tiny-files")
def _():
    data = b"\0" * 32767 + b"XY"
    return cab([(1, mszip(data))],
               [(b"empty", 0, 0, 0, 0), (b"n" * 255, 32767, 0, 0, 0x20),
                (b"last-of-block", 1, 32767, 0, 0xFFFF),
                (b"first-of-next", 1, 32768, 0, 0x20),
                (b"empty-at-end", 0, 32769, 0, 0x20)])


@seed("cab.boundary__spanned-folder-indexes-max-strings")
def _():
    return cab([(0, [(b"from-prev", 9)]), (0, [(b"to-next", 7)])],
               [(b"continued", 9, 0, 0xFFFD, 0x20),
                (b"goes-on", 7, 0, 0xFFFE, 0x20)],
               prev=(b"p" * 255, b"d"), nxt=(b"n" * 254, b"disk" * 63))


@seed("cab.semantic__bad-checksum-overlapping-files")
def _():
    blocks = mszip(TEXT)
    wrong = [(blocks[0][0], len(TEXT) + 50)]
    return cab([(0, [(TEXT, len(TEXT))]), (1, wrong)],
               [(b"whole", len(TEXT), 0, 0, 0x20),
                (b"overlap", 40, 10, 0, 0x20),
                (b"past-end", 500, 120, 0, 0x20),
                (b"wrong-size", len(TEXT) + 50, 0, 1, 0x20)],
               sum_xor=0x01010101, total=99)


@seed("cab.malformed__lzx-bad-block-type-and-quantum")
def _():
    z = Lzx(16)
    z.block(1, TEXT, 0, 60)
    z.s += bits(7, 3) + bits(90, 24) + "1011" * 30
    return cab([(3 | 16 << 8, [(z.finish(), len(TEXT))]),
                (1, [(b"KC\x07\xff\xff", 20)]),
                (2 | 0x1400, [(b"quantum?", 30)])],
               [(b"lzx", len(TEXT), 0, 0, 0x20), (b"zip", 20, 0, 1, 0x20),
                (b"quantum", 30, 0, 2, 0x20)])


@seed("cab.truncated__mszip-inside-dynamic-block")
def _():
    data = bytes((i * i * 7 + i // 5) % 61 + 32 for i in range(1500))
    full = cab([(1, mszip(data))],
               [(b"a", 700, 0, 0, 0x20), (b"b", 800, 700, 0, 0x20)])
    return full[:len(full) * 2 // 3]


@seed("cab.oversized__lzx-huge-file-and-block-count")
def _():
    z = Lzx(21)
    z.block(1, TEXT, 0, len(TEXT))
    z.s += bits(1, 3) + bits(0xFFFFFF, 24)
    return cab([(3 | 21 << 8, [(z.finish(), 32768)])],
               [(b"huge", 0x7FFF8000, 0, 0, 0x20),
                (b"far", 0x7FFFFFFF, 0x7FFF0000, 0, 0x20)],
               total=0xFFFFFFFF, nblocks=65535, nfiles=65535)


# ------------------------------------------------------------ main

def main():
    if len(sys.argv) != 2:
        print("usage: %s OUTPUT_DIRECTORY" % sys.argv[0], file=sys.stderr)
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
            print("%s: %s: %s" % (name, type(exc).__name__, exc),
                  file=sys.stderr)
    print("wrote %d of %d seeds" % (written, len(SEEDS)))
    return 0 if written else 1


if __name__ == "__main__":
    sys.exit(main())
```