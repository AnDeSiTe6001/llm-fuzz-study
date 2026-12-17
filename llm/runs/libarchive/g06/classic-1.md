```python
#!/usr/bin/env python3
"""Generate seed files for fuzzing libarchive (tar, cpio, ar, mtree, warc, lha, cab)."""
import bisect
import gzip
import hashlib
import heapq
import os
import random
import struct
import sys
import zlib

SEEDS = []
MT = 1600000000
DOS_DATE = (40 << 9) | (9 << 5) | 13
DOS_TIME = (12 << 11) | (26 << 5) | 20


def seed(name):
    def deco(fn):
        SEEDS.append((name, fn))
        return fn
    return deco


def text(n, key=1):
    """Deterministic, compressible text of exactly n bytes."""
    rng = random.Random(key)
    words = ["archive", "header", "entry", "block", "window", "offset", "size",
             "the", "of", "and", "checksum", "folder", "stream", "code"]
    out = []
    total = 0
    while total < n:
        w = words[int(rng.random() * len(words))]
        w += "\n" if rng.random() < 0.1 else " "
        out.append(w)
        total += len(w)
    return "".join(out).encode()[:n]


def pad(data, n):
    return data + b"\0" * (-len(data) % n)


# ---------------------------------------------------------------- compression
class Bits:
    """MSB-first bit writer."""

    def __init__(self):
        self.bits = []

    def put(self, value, n):
        for i in range(n - 1, -1, -1):
            self.bits.append((value >> i) & 1)

    def getvalue(self, align=8):
        bits = self.bits + [0] * (-len(self.bits) % align)
        out = bytearray()
        for i in range(0, len(bits), 8):
            v = 0
            for b in bits[i:i + 8]:
                v = v * 2 + b
            out.append(v)
        return bytes(out)


def lz_tokens(data, start, end, max_dist, max_len):
    """Greedy LZ77: yields literals (int) or (length, distance)."""
    last = {}
    for i in range(0, start):
        last[data[i:i + 3]] = i
    out = []
    i = start
    while i < end:
        j = last.get(data[i:i + 3]) if i + 3 <= end else None
        n = 0
        if j is not None and i - j <= max_dist:
            while n < max_len and i + n < end and data[j + n] == data[i + n]:
                n += 1
        if n >= 3:
            out.append((n, i - j))
        else:
            out.append(data[i])
            n = 1
        for k in range(i, i + n):
            last[data[k:k + 3]] = k
        i += n
    return out


def huff_lengths(symbols, size, limit=16):
    """Huffman code lengths; a lone symbol gets a dummy partner."""
    freq = {}
    for s in symbols:
        freq[s] = freq.get(s, 0) + 1
    lens = [0] * size
    if not freq:
        return lens
    if len(freq) == 1:
        freq[1 if 0 in freq else 0] = 1
    while True:
        lens = [0] * size
        heap = [(f, s, [s]) for s, f in sorted(freq.items())]
        heapq.heapify(heap)
        order = size
        while len(heap) > 1:
            a = heapq.heappop(heap)
            b = heapq.heappop(heap)
            merged = a[2] + b[2]
            for s in merged:
                lens[s] += 1
            heapq.heappush(heap, (a[0] + b[0], order, merged))
            order += 1
        if max(lens) <= limit:
            return lens
        freq = {s: f // 2 + 1 for s, f in freq.items()}


def canon(lens):
    out = {}
    code = 0
    for n in range(1, max(lens) + 1):
        for s, length in enumerate(lens):
            if length == n:
                out[s] = (code, n)
                code += 1
        code <<= 1
    return out


def lzh_put_table(w, syms, size, nbits, special):
    """Write a PT-style table, return the code map."""
    used = sorted(set(syms))
    if len(used) <= 1:
        s = used[0] if used else 0
        w.put(0, nbits)
        w.put(s, nbits)
        return {s: (0, 0)}
    lens = huff_lengths(syms, size)
    n = size
    while lens[n - 1] == 0:
        n -= 1
    w.put(n, nbits)
    i = 0
    while i < n:
        k = lens[i]
        i += 1
        if k <= 6:
            w.put(k, 3)
        else:
            w.put((1 << (k - 3)) - 2, k - 3)
        if i == special:
            while i < 6 and lens[i] == 0:
                i += 1
            w.put(i - 3, 2)
    return canon(lens)


def lzh(data, wbits, block_tokens=4000):
    """Encoder for -lh5- (13), -lh6- (15) and -lh7- (16)."""
    w = Bits()
    tokens = lz_tokens(data, 0, len(data), (1 << wbits) - 1, 256)
    for at in range(0, len(tokens), block_tokens):
        part = tokens[at:at + block_tokens]
        csyms = [t if isinstance(t, int) else t[0] - 3 + 256 for t in part]
        psyms = [(t[1] - 1).bit_length() for t in part if not isinstance(t, int)]
        w.put(len(part), 16)
        if len(set(csyms)) == 1:
            w.put(0, 5)
            w.put(0, 5)
            w.put(0, 9)
            w.put(csyms[0], 9)
            ccode = {csyms[0]: (0, 0)}
        else:
            lens = huff_lengths(csyms, 510)
            n = 510
            while lens[n - 1] == 0:
                n -= 1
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
                if run <= 2:
                    ops += [(0, 0, 0)] * run
                elif run <= 18:
                    ops.append((1, run - 3, 4))
                elif run == 19:
                    ops += [(0, 0, 0), (1, 15, 4)]
                else:
                    ops.append((2, run - 20, 9))
            tcode = lzh_put_table(w, [o[0] for o in ops], 19, 5, 3)
            w.put(n, 9)
            for s, extra, nb in ops:
                w.put(*tcode[s])
                w.put(extra, nb)
            ccode = canon(lens)
        pcode = lzh_put_table(w, psyms, wbits + 1, 5 if wbits >= 15 else 4, -1)
        for t, c in zip(part, csyms):
            w.put(*ccode[c])
            if not isinstance(t, int):
                d = t[1] - 1
                p = d.bit_length()
                w.put(*pcode[p])
                if p > 1:
                    w.put(d - (1 << (p - 1)), p - 1)
    return w.getvalue()


class Lzx:
    SLOTS = {15: 30, 16: 32, 17: 34, 18: 36, 19: 38, 20: 42, 21: 50}

    def __init__(self, wbits, translation=None):
        self.w = Bits()
        self.wbits = wbits
        self.main = [0] * (256 + 8 * self.SLOTS[wbits])
        self.length = [0] * 249
        self.r = [1, 1, 1]
        self.base = []
        self.extra = []
        b = 0
        for s in range(51):
            e = 0 if s < 4 else min(17, s // 2 - 1)
            self.base.append(b)
            self.extra.append(e)
            b += 1 << e
        if translation is None:
            self.w.put(0, 1)
        else:
            self.w.put(1, 1)
            self.w.put(translation, 32)

    def put_lens(self, old, new):
        ops = []
        i = 0
        while i < len(new):
            run = 1
            while i + run < len(new) and new[i + run] == new[i]:
                run += 1
            delta = (old[i] - new[i]) % 17
            if new[i] == 0 and run >= 20:
                k = min(run, 51)
                ops.append((18, k - 20, 5))
            elif new[i] == 0 and run >= 4:
                k = min(run, 19)
                ops.append((17, k - 4, 4))
            elif run >= 4:
                k = min(run, 5)
                ops.append((19, k - 4, 1))
                ops.append((delta, 0, 0))
            else:
                k = 1
                ops.append((delta, 0, 0))
            i += k
        lens = huff_lengths([o[0] for o in ops], 20, 15)
        for n in lens:
            self.w.put(n, 4)
        codes = canon(lens)
        for s, extra, nb in ops:
            self.w.put(*codes[s])
            self.w.put(extra, nb)

    def compressed(self, data, start, end, aligned=False):
        syms = []
        for t in lz_tokens(data, start, end, (1 << self.wbits) - 3, 257):
            if isinstance(t, int):
                syms.append((t, None, 0, 0))
                continue
            length, off = t
            low = 0
            if off in self.r:
                slot = self.r.index(off)
                self.r[0], self.r[slot] = self.r[slot], self.r[0]
            else:
                self.r = [off] + self.r[:2]
                slot = bisect.bisect_right(self.base, off + 2) - 1
                low = off + 2 - self.base[slot]
            h = min(length - 2, 7)
            syms.append((256 + slot * 8 + h,
                         length - 9 if h == 7 else None, slot, low))
        w = self.w
        w.put(2 if aligned else 1, 3)
        w.put(end - start, 24)
        acode = {}
        if aligned:
            al = [s[3] & 7 for s in syms if self.extra[s[2]] >= 3]
            alens = huff_lengths(al + list(range(8)), 8, 7)
            for n in alens:
                w.put(n, 3)
            acode = canon(alens)
        main = huff_lengths([s[0] for s in syms], len(self.main))
        length = huff_lengths([s[1] for s in syms if s[1] is not None], 249)
        self.put_lens(self.main[:256], main[:256])
        self.put_lens(self.main[256:], main[256:])
        self.put_lens(self.length, length)
        self.main = main
        self.length = length
        mcode = canon(main)
        lcode = canon(length)
        for m, ls, slot, low in syms:
            w.put(*mcode[m])
            if ls is not None:
                w.put(*lcode[ls])
            e = self.extra[slot]
            if aligned and e >= 3:
                w.put(low >> 3, e - 3)
                w.put(*acode[low & 7])
            else:
                w.put(low, e)

    def stored(self, data):
        w = self.w
        w.put(3, 3)
        w.put(len(data), 24)
        w.put(0, 16 - len(w.bits) % 16)
        raw = pad(struct.pack("<3I", *self.r) + data, 2)
        for i in range(0, len(raw), 2):
            w.put(raw[i + 1], 8)
            w.put(raw[i], 8)

    def getvalue(self):
        b = self.w.getvalue(16)
        out = bytearray(len(b))
        out[0::2] = b[1::2]
        out[1::2] = b[0::2]
        return bytes(out)


# ------------------------------------------------------------------------ tar
USTAR = b"ustar\x0000"
GNU = b"ustar  \0"
V7 = b"\0" * 8
TAR_END = b"\0" * 1024


def octal(v, width):
    return b"%0*o\0" % (width - 1, v)


def b256(v, width):
    raw = bytearray((v % (1 << (8 * width))).to_bytes(width, "big"))
    raw[0] |= 0x80
    return bytes(raw)


def tar_hdr(name, size=0, typ=b"0", link=b"", mode=0o644, magic=USTAR,
            dev=None, prefix=b"", patch=None, bad_sum=False):
    h = bytearray(512)

    def setf(off, val):
        h[off:off + len(val)] = val

    setf(0, name[:100])
    setf(100, octal(mode, 8))
    setf(108, octal(1000, 8))
    setf(116, octal(1000, 8))
    setf(124, octal(size, 12))
    setf(136, octal(MT, 12))
    setf(156, typ)
    setf(157, link[:100])
    setf(257, magic)
    if magic != V7:
        setf(265, b"user")
        setf(297, b"group")
        if dev:
            setf(329, octal(dev[0], 8))
            setf(337, octal(dev[1], 8))
        setf(345, prefix[:155])
    for off, val in (patch or {}).items():
        setf(off, val)
    setf(148, b" " * 8)
    total = sum(h) + (77 if bad_sum else 0)
    setf(148, b"%06o\0 " % total)
    assert len(h) == 512
    return bytes(h)


def tar_file(name, data=b"", **kw):
    return tar_hdr(name, len(data), **kw) + pad(data, 512)


def pax_rec(key, value):
    body = b" " + key + b"=" + value + b"\n"
    n = len(body)
    while len(str(n)) + len(body) != n:
        n = len(str(n)) + len(body)
    return str(n).encode() + body


def pax(records, typ=b"x"):
    return tar_file(b"PaxHeaders/entry",
                    b"".join(pax_rec(k, v) for k, v in records), typ=typ)


def apple_double():
    finder = b"TEXTttxt" + b"\0" * 24
    fork = b"resource fork data"
    head = struct.pack(">II16sH", 0x00051607, 0x00020000, b"Mac OS X        ", 2)
    off = len(head) + 24
    head += struct.pack(">III", 9, off, len(finder))
    head += struct.pack(">III", 2, off + len(finder), len(fork))
    return head + finder + fork


@seed("tar.valid__ustar-all-entry-types")
def _():
    return b"".join([
        tar_hdr(b"dir/", typ=b"5", mode=0o755),
        tar_file(b"dir/file.txt", b"hello ustar\n"),
        tar_hdr(b"dir/hard", typ=b"1", link=b"dir/file.txt"),
        tar_hdr(b"dir/soft", typ=b"2", link=b"file.txt", mode=0o777),
        tar_hdr(b"dir/chr", typ=b"3", dev=(1, 3)),
        tar_hdr(b"dir/blk", typ=b"4", dev=(8, 1)),
        tar_hdr(b"dir/fifo", typ=b"6"),
        tar_file(b"contiguous", b"c" * 20, typ=b"7"),
        tar_file(b"leaf.txt", b"prefixed", prefix=b"a/long/prefix/directory"),
        TAR_END])


@seed("tar.valid__gnu-longname-old-sparse")
def _():
    longname = b"very/" * 30 + b"long-name.txt"
    longlink = b"target/" * 20 + b"end"
    runs = [(i * 2048, 512) for i in range(6)]
    cells = [octal(o, 12) + octal(n, 12) for o, n in runs]
    sparse = tar_hdr(b"sparse.bin", 6 * 512, typ=b"S", magic=GNU, patch={
        345: octal(MT + 1, 12), 357: octal(MT + 2, 12),
        386: b"".join(cells[:4]), 482: b"\1", 483: octal(6 * 2048, 12)})
    ext = b"".join(cells[4:]).ljust(512, b"\0")
    return b"".join([
        tar_file(b"././@LongLink", longname + b"\0", typ=b"L", magic=GNU),
        tar_file(longname, b"long name body", magic=GNU),
        tar_file(b"././@LongLink", longlink + b"\0", typ=b"K", magic=GNU),
        tar_hdr(b"symlink", typ=b"2", link=longlink, magic=GNU),
        sparse, ext, text(6 * 512), TAR_END])


@seed("tar.valid__pax-global-xattr-acl")
def _():
    return b"".join([
        pax([(b"comment", b"global comment"), (b"gname", b"group")], b"g"),
        pax([
            (b"path", "unicode/\u00e9\u00e8-\u65e5\u672c.txt".encode()),
            (b"mtime", b"1600000000.123456789"),
            (b"atime", b"1600000001.5"),
            (b"ctime", b"1600000002.25"),
            (b"LIBARCHIVE.creationtime", b"1500000000.75"),
            (b"uid", b"3000000"), (b"gid", b"3000001"),
            (b"uname", b"user"),
            (b"SCHILY.dev", b"2049"), (b"SCHILY.ino", b"123456"),
            (b"SCHILY.nlink", b"1"), (b"SCHILY.fflags", b"nodump"),
            (b"SCHILY.acl.access",
             b"user::rw-,user:user:r--:1000,group::r--,mask::r--,other::r--"),
            (b"SCHILY.xattr.user.note", b"binary\0value"),
            (b"LIBARCHIVE.xattr.user.b64%20key", b"aGVsbG8gd29ybGQ"),
            (b"LIBARCHIVE.symlinktype", b"file"),
        ]),
        tar_file(b"fallback.txt", b"pax body"),
        pax([(b"hdrcharset", b"BINARY"), (b"path", b"raw-\xff\xfe"),
             (b"linkpath", b"t/" * 70 + b"x")]),
        tar_hdr(b"lnk", typ=b"2", link=b"short"),
        pax([(b"path", b"schily"),
             (b"SCHILY.acl.ace",
              b"owner@:rw-p--aARWcCos:-------:allow,"
              b"everyone@:r-----a-R-c--s:-------:allow")]),
        tar_file(b"schily", b"nfs4 acl"),
        TAR_END])


@seed("tar.valid__pax-sparse-00-and-10")
def _():
    data = b"A" * 100 + b"B" * 50
    v00 = pax([
        (b"GNU.sparse.size", b"5000"), (b"GNU.sparse.numblocks", b"2"),
        (b"GNU.sparse.offset", b"0"), (b"GNU.sparse.numbytes", b"100"),
        (b"GNU.sparse.offset", b"4000"), (b"GNU.sparse.numbytes", b"50")])
    smap = pad(b"3\n0\n100\n2000\n50\n8192\n0\n", 512)
    v10 = pax([
        (b"GNU.sparse.major", b"1"), (b"GNU.sparse.minor", b"0"),
        (b"GNU.sparse.name", b"real-name.bin"),
        (b"GNU.sparse.realsize", b"8192")])
    return b"".join([v00, tar_file(b"sparse00.bin", data), v10,
                     tar_file(b"GNUSparseFile.0/real-name.bin", smap + data),
                     TAR_END])


@seed("tar.boundary__base256-and-full-fields")
def _():
    return b"".join([
        tar_file(b"n" * 100, b"x", prefix=b"p" * 155),
        tar_hdr(b"m" * 99, typ=b"2", link=b"l" * 100),
        tar_hdr(b"octal-max", patch={108: b"77777777", 116: b"7777777\0",
                                     136: b"777777777777"}),
        tar_hdr(b"b256-max", magic=GNU, patch={
            108: b256((1 << 62) - 1, 8), 116: b256(1 << 31, 8),
            124: b256(0, 12), 136: b256((1 << 63) - 1, 12)}),
        tar_hdr(b"b256-negative", magic=GNU, patch={136: b"\xff" * 12}),
        tar_file(b"block-minus-1", b"a" * 511),
        tar_file(b"block-exact", b"b" * 512),
        tar_file(b"block-plus-1", b"c" * 513),
        TAR_END])


@seed("tar.boundary__pax-sparse-01-edge-map")
def _():
    big = str((1 << 63) - 1).encode()
    return b"".join([
        pax([(b"GNU.sparse.name", b"zero-runs"), (b"GNU.sparse.size", b"1025"),
             (b"GNU.sparse.numblocks", b"4"),
             (b"GNU.sparse.map", b"0,0,0,1,1024,1,1025,0")]),
        tar_file(b"s1", b"xy"),
        pax([(b"GNU.sparse.name", b"max-offset"), (b"GNU.sparse.size", big),
             (b"GNU.sparse.numblocks", b"2"),
             (b"GNU.sparse.map", b"0,1," + big + b",0")]),
        tar_file(b"s2", b"z"),
        tar_file(b"PaxHeaders/empty", b"", typ=b"x"),
        tar_file(b"after-empty-pax", b"ok"),
        TAR_END])


@seed("tar.semantic__pax-size-conflict-bad-checksum")
def _():
    return b"".join([
        tar_file(b"v7-file", b"old format", magic=V7),
        tar_hdr(b"v7-dir/", magic=V7, typ=b"\0"),
        pax([(b"size", b"700"), (b"path", b"first"), (b"path", b"second")]),
        tar_hdr(b"conflict", 5) + pad(b"q" * 700, 512),
        tar_file(b"hardlink-with-body", b"body", typ=b"1", link=b"v7-file"),
        tar_hdr(b"dir-with-size/", 4, typ=b"5") + pad(b"data", 512),
        tar_file(b"wrong-checksum", b"still readable", bad_sum=True),
        TAR_END])


@seed("tar.malformed__solaris-acl-and-pax-records")
def _():
    good = pax_rec(b"path", b"renamed")
    bad = good + b"99 mtime=12\nxx no-length=1\n5 a\n"
    return b"".join([
        tar_hdr(b"VolumeLabel", typ=b"V", magic=GNU),
        tar_file(b"acl", b"1000003\0user::rwx,group:r-x,bogus:zz\0", typ=b"A"),
        tar_file(b"has-acl", b"1"),
        pax([(b"mtime", b"12.x9"), (b"LIBARCHIVE.xattr.%zz", b"!!!*"),
             (b"SCHILY.acl.default", b"user:::::,foo"),
             (b"GNU.sparse.map", b"1,,a,-5")]),
        tar_file(b"odd-values", b"2"),
        tar_file(b"unknown-type", b"3", typ=b"Z"),
        tar_file(b"PaxHeaders/bad", bad, typ=b"x"),
        tar_file(b"target", b"4", patch={100: b"9z8\0\0\0\0\0"}),
        TAR_END])


@seed("tar.truncated__gzip-concatenated-appledouble")
def _():
    first = tar_file(b"one", b"first archive") + TAR_END
    meta = tar_file(b"._two", apple_double())
    second = meta + tar_file(b"two", text(900))
    whole = first + meta + tar_file(b"two", b"with metadata") + TAR_END + second
    return gzip.compress(whole[:-700], mtime=0)


@seed("tar.oversized__longname-and-sparse-map")
def _():
    smap = pad(b"99999999\n0\n1099511627776\n2199023255552\n512\n", 512)
    return b"".join([
        tar_file(b"ok", b"1"),
        pax([(b"GNU.sparse.major", b"1"), (b"GNU.sparse.minor", b"0"),
             (b"GNU.sparse.name", b"huge"),
             (b"GNU.sparse.realsize", b"9223372036854775807")]),
        tar_hdr(b"GNUSparseFile.0/huge",
                patch={124: b256(1 << 45, 12)}, magic=GNU),
        smap,
        tar_hdr(b"././@LongLink", typ=b"L", magic=GNU,
                patch={124: b256(1 << 40, 12)}),
        b"name" * 128])


# ----------------------------------------------------------------------- cpio
def newc(name, data=b"", ino=1, mode=0o100644, nlink=1, magic=b"070701",
         check=0, size=None, namesize=None, rdev=(0, 0)):
    nm = name + b"\0"
    vals = [ino, mode, nlink, 1000, 1000, MT,
            len(data) if size is None else size, 8, 1, rdev[0], rdev[1],
            len(nm) if namesize is None else namesize, check]
    h = magic + b"".join(b"%08x" % v for v in vals)
    return pad(h + nm, 4) + pad(data, 4)


def odc(name, data=b"", ino=1, mode=0o100644, nlink=1, uid=1000, mtime=MT):
    nm = name + b"\0"
    return (b"070707" + b"%06o%06o%06o%06o%06o%06o%06o%011o%06o%011o" % (
        1, ino, mode, uid, uid, nlink, 0, mtime, len(nm), len(data)) + nm + data)


def bincpio(name, data=b"", end="<", ino=1, mode=0o100644, nlink=1):
    nm = name + b"\0"
    h = struct.pack(end + "13H", 0o070707, 1, ino, mode, 1000, 1000, nlink, 0,
                    MT >> 16, MT & 0xFFFF, len(nm),
                    len(data) >> 16, len(data) & 0xFFFF)
    return h + pad(nm, 2) + pad(data, 2)


TRAILER = b"TRAILER!!!"


@seed("cpio.valid__newc-hardlinks-symlink-device")
def _():
    return pad(b"".join([
        newc(b"dir", mode=0o040755, ino=2, nlink=2),
        newc(b"dir/link-a", ino=3, nlink=2),
        newc(b"dir/link-b", b"shared data", ino=3, nlink=2),
        newc(b"dir/sym", b"link-a", ino=4, mode=0o120777),
        newc(b"dir/null", ino=5, mode=0o020666, rdev=(1, 3)),
        newc(TRAILER, ino=0, mode=0)]), 512)


@seed("cpio.valid__rpm-wrapped-binary-little-endian")
def _():
    lead = struct.pack(">4sBBHH66sHH16s", b"\xed\xab\xee\xdb", 3, 0, 0, 1,
                       b"seed-1.0-1", 1, 5, b"")

    def section(tag, value):
        store = value + b"\0"
        return (b"\x8e\xad\xe8\x01\0\0\0\0" + struct.pack(">II", 1, len(store))
                + struct.pack(">IIII", tag, 6, 0, 1) + store)

    body = (bincpio(b"bin/odd", b"12345", ino=7)
            + bincpio(b"bin/sym", b"odd", ino=8, mode=0o120777)
            + bincpio(TRAILER, ino=0, mode=0))
    return lead + pad(section(269, b"0" * 40), 8) + section(1000, b"seed") + body


@seed("cpio.boundary__odc-field-limits")
def _():
    return b"".join([
        odc(b"", b""),
        odc(b"a", b"1", ino=0),
        odc(b"max", b"", ino=0o777777, uid=0o777777, nlink=0o777777,
            mtime=0o77777777777),
        odc(b"d/" * 127 + b"e", b"long path"),
        odc(b"empty-link", b"", mode=0o120777),
        odc(TRAILER, mode=0)])


@seed("cpio.semantic__crc-wrong-sum-nlink-conflict")
def _():
    d = b"checksummed body"
    return b"".join([
        newc(b"good", d, magic=b"070702", check=sum(d)),
        newc(b"bad", d, ino=2, magic=b"070702", check=sum(d) + 1),
        newc(b"same-inode", b"other", ino=2, nlink=3, magic=b"070702", check=7),
        newc(b"same-inode-dir", b"dir data", ino=2, nlink=3, mode=0o040755,
             magic=b"070702", check=0),
        newc(TRAILER, b"trailer data", magic=b"070702")])


@seed("cpio.malformed__newc-junk-resync-bad-hex")
def _():
    broken = bytearray(newc(b"bad-hex", b"zz", ino=3))
    broken[14:22] = b"00zz81a4"
    return b"".join([
        newc(b"first", b"1234"),
        b"junk 07070 07070X between entries 0707",
        newc(b"after-junk", b"5678", ino=2),
        bytes(broken),
        newc(b"name-without-nul", b"x", ino=4, namesize=10),
        newc(TRAILER)])


@seed("cpio.truncated__binary-big-endian-in-data")
def _():
    return (bincpio(b"first", b"complete", end=">")
            + bincpio(b"second", text(300), end=">", ino=2))[:-170]


@seed("cpio.oversized__afio-large-header")
def _():
    def afio(name, size, data):
        nm = name + b"\0"
        h = (b"070727" + b"%08x" % 1 + b"%016x" % 99 + b"m" + b"%06o" % 0o100644
             + b"%08x%08x%08x%08x" % (1000, 1000, 1, 0) + b"%016x" % MT + b"n"
             + b"%04x%04x%04x" % (len(nm), 0, 0) + b"s" + b"%016x" % size + b":")
        assert len(h) == 116
        return h + nm + data
    return (afio(b"small", 5, b"hello")
            + afio(b"huge", (1 << 63) - 1, b"only a little data"))


# ------------------------------------------------------------------------- ar
AR = b"!<arch>\n"


def ar_ent(name, data=b"", size=None, fmag=b"`\n", mode=b"100644"):
    sz = len(data) if size is None else size
    h = (name.ljust(16) + str(MT).encode().ljust(12) + b"1000  " + b"1000  "
         + mode.ljust(8) + str(sz).encode().ljust(10) + fmag)
    assert len(h) == 60
    return h + data + (b"\n" if len(data) % 2 else b"")


@seed("ar.valid__gnu-symtab-and-string-table")
def _():
    names = b"a-long-member-name.o/\nanother-long-member-name.o/\n"
    sym = struct.pack(">II", 1, 8) + b"main\0"
    return (AR + ar_ent(b"/", sym) + ar_ent(b"//", names)
            + ar_ent(b"/0", b"object one") + ar_ent(b"/22", b"odd")
            + ar_ent(b"short.o/", b"object two"))


@seed("ar.boundary__bsd-name-fills-member")
def _():
    return (AR + ar_ent(b"#1/8", b"exactly8")
            + ar_ent(b"#1/1", b"xD")
            + ar_ent(b"#1/12", b"padded.o\0\0\0\0body")
            + ar_ent(b"sixteen-chars-nm", b"")
            + ar_ent(b"#1/0", b"no name")
            + ar_ent(b"#1/9", b"8 bytes."))


@seed("ar.semantic__gnu-offset-outside-table")
def _():
    return (AR + ar_ent(b"//", b"only-one-long-name.o/\n")
            + ar_ent(b"/5", b"offset inside a name")
            + ar_ent(b"dup.o/", b"one") + ar_ent(b"dup.o/", b"two")
            + ar_ent(b"/4000", b"offset past the end"))


@seed("ar.malformed__bad-numbers-and-fmag")
def _():
    return (AR + ar_ent(b"bad-mode.o/", b"data", mode=b"10x9z")
            + ar_ent(b"/", b"\0\0")
            + ar_ent(b"a/b/c.o", b"embedded slashes")
            + ar_ent(b"broken.o/", b"data", fmag=b"'\r")
            + ar_ent(b"after.o/", b"data"))


@seed("ar.truncated__bsd-symdef-long-name")
def _():
    sym = struct.pack("<III", 8, 0, 100) + struct.pack("<I", 8) + b"_main\0\0\0"
    full = (AR + ar_ent(b"__.SYMDEF", sym)
            + ar_ent(b"#1/20", b"__.SYMDEF SORTED\0\0\0\0" + sym))
    return full[:-(len(sym) + 9)]


@seed("ar.oversized__huge-string-table")
def _():
    return (AR + ar_ent(b"ok.o/", b"fine")
            + ar_ent(b"//", b"name-in-huge-table.o/\n", size=268435455)
            + ar_ent(b"/0", b"tail", size=9999999999))


# ---------------------------------------------------------------------- mtree
@seed("mtree.valid__v1-set-unset-digests")
def _():
    d = b"mtree body"

    def hx(n):
        return hashlib.new(n, d).hexdigest()

    return "\n".join([
        "#mtree",
        "# comment line",
        "/set type=file uid=1000 gid=1000 uname=user gname=group mode=0644 nlink=1",
        ".               type=dir mode=0755 nlink=3 time=1600000000.000000000",
        "    file\\040one  size=10 time=1600000000.123456789 cksum=1234567890 \\",
        "                md5digest=" + hx("md5") + " \\",
        "                sha1digest=" + hx("sha1") + " \\",
        "                sha256digest=" + hx("sha256"),
        "    strong      size=10 sha384=" + hx("sha384") + " \\",
        "                sha512=" + hx("sha512") + " rmd160=" + "0a" * 20,
        "/unset uid gid",
        "subdir          type=dir mode=u=rwx,go=rx",
        "    link        type=link link=../file\\040one mode=0777",
        "    pipe        type=fifo flags=uchg,nodump",
        "    sock        type=socket optional",
        "..",
        "/unset all",
        "..", ""]).encode()


@seed("mtree.valid__form-d-devices-no-signature")
def _():
    return "\n".join([
        "/set uid=0 gid=0",
        "type=dir mode=0755 .//",
        "type=char mode=0666 device=native,1,3 ./dev/null",
        "type=block mode=0660 device=linux,8,1 ./dev/sda1",
        "type=char mode=0600 device=freebsd,0x10,0x20 ./dev/fbsd",
        "type=char mode=0600 device=netbsd,4,5 ./dev/nbsd",
        "type=block mode=0600 device=bsdos,1,2,3 ./dev/bsdos",
        "type=char mode=0600 device=0x1234 ./dev/plain",
        "type=file inode=77 resdevice=native,8,2 size=3 ./etc/file",
        ""]).replace(".//", "./").encode()


@seed("mtree.boundary__numeric-limits")
def _():
    m = (1 << 63) - 1
    return "\n".join([
        "#mtree v2.0",
        "./zero type=file size=0 uid=0 gid=0 mode=0 time=0.0 nlink=0",
        "./one type=file size=1 mode=01 time=1.1 nlink=1",
        f"./max-1 type=file size={m - 1} uid={m - 1} time={m - 1}.999999998",
        f"./max type=file size={m} uid={m} gid={m} mode=07777 time={m}.999999999",
        f"./over type=file size={m + 1} uid={m + 1} time={m + 1}.1000000000",
        "./neg type=file size=-1 uid=-9223372036854775808 time=-9223372036854775809.0",
        "./hex type=file size=0x7fffffffffffffff inode=0xffffffffffffffff",
        "./" + "n" * 255 + " type=file mode=0177777",
        ""]).encode()


@seed("mtree.semantic__duplicate-contradictory-entries")
def _():
    return "\n".join([
        "#mtree",
        "./a type=file size=10 mode=0644",
        "./a type=dir mode=0755",
        "./a type=file size=20 size=30 uid=1 uid=2",
        "./b type=file link=elsewhere device=native,1,2",
        "./c type=link size=99",
        "./d type=dir size=4096 md5=" + "0" * 32,
        "./d/../a nochange type=file",
        "e type=file",
        "..",
        "..",
        "..",
        "f ignore optional type=dir",
        ""]).encode()


@seed("mtree.malformed__bad-keywords-and-escapes")
def _():
    return "\n".join([
        "#mtree",
        "./esc\\9\\04\\x41\\#\\s\\ type=file",
        "./odd-digest type=file md5=abc sha1=" + "zz" * 20 + " sha256=12",
        "./unknown type=blob frobnicate=1 mode=u+q size= time=.5",
        "./novalue uid gid= =5 ==",
        "/unset nosuchkeyword",
        "/set type=",
        "./dev type=char device=native,1,2,3,4 ",
        "./dev2 type=char device=martian,1,2",
        "/bogus directive",
        "./never type=file", ""]).encode()


@seed("mtree.truncated__continued-digest-line")
def _():
    full = ("#mtree\n/set type=file mode=0644\n./whole size=4\n"
            "./cut size=12 time=1600000000.5 \\\n    uname=user \\\n"
            "    sha256digest=" + hashlib.sha256(b"cut").hexdigest() + "\n")
    return full[:-37].encode()


@seed("mtree.oversized__deep-tree-huge-sizes")
def _():
    lines = ["#mtree", "/set type=dir mode=0755 nlink=4294967295"]
    lines += ["level%d" % i for i in range(150)]
    lines += ["leaf type=file size=9223372036854775807 " + "\\\n  "
              + "flags=" + ",".join(["uchg"] * 100)]
    lines += ["many%d type=file size=1099511627776" % i for i in range(40)]
    return ("\n".join(lines) + "\n").encode()


# ----------------------------------------------------------------------- warc
def warc(rtype, body=b"", uri=None, ver=b"1.0", date=b"2020-09-13T12:26:40Z",
         length=None, extra=()):
    lines = [b"WARC/" + ver]
    if rtype is not None:
        lines.append(b"WARC-Type: " + rtype)
    if uri is not None:
        lines.append(b"WARC-Target-URI: " + uri)
    if date is not None:
        lines.append(b"WARC-Date: " + date)
    lines.append(b"WARC-Record-ID: <urn:uuid:00000000-0000-4000-8000-000000000001>")
    lines += list(extra)
    if length is None:
        length = str(len(body)).encode()
    if length != b"":
        lines.append(b"Content-Length: " + length)
    return b"\r\n".join(lines) + b"\r\n\r\n" + body + b"\r\n\r\n"


HTTP = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\n\r\n"
        b"<html></html>")


@seed("warc.valid__warcinfo-file-resources")
def _():
    info = b"software: seed-generator\r\nformat: WARC File Format 1.0\r\n"
    return b"".join([
        warc(b"warcinfo", info, extra=[b"Content-Type: application/warc-fields"]),
        warc(b"resource", b"resource body", b"file:///srv/data/page.txt",
             extra=[b"Last-Modified: 2019-02-28T23:59:59Z"]),
        warc(b"metadata", b"via: none\r\n", b"file:///srv/data/page.txt"),
        warc(b"resource", b"second", b"file://relative/second.txt")])


@seed("warc.valid__gzip-members-http-response-v018")
def _():
    recs = [
        warc(b"request", b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
             b"http://example.com/index.html", ver=b"0.18"),
        warc(b"response", HTTP, b"http://example.com/index.html", ver=b"0.18"),
        warc(b"response", HTTP, b"https://example.com/dir/", ver=b"0.18"),
        warc(b"revisit", b"", b"http://example.com/index.html", ver=b"0.18"),
        warc(b"conversion", b"text", b"http://example.com/c.txt", ver=b"0.18"),
        warc(b"response", b"ftp data", b"ftp://example.com/f.bin", ver=b"0.18")]
    return b"".join(gzip.compress(r, mtime=0) for r in recs)


@seed("warc.boundary__zero-length-and-date-limits")
def _():
    return b"".join([
        warc(b"resource", b"", b"file:///empty", ver=b"0.12"),
        warc(b"resource", b"1", b"file:///one", date=b"1970-01-01T00:00:00Z"),
        warc(b"resource", b"22", b"file:///leap", date=b"2020-02-29T23:59:60Z"),
        warc(b"resource", b"333", b"file:///late", date=b"9999-12-31T23:59:59Z"),
        warc(b"resource", b"4", b"file:///x"),
        warc(b"resource", b"5", b"http://h"),
        warc(b"resource", b"6", b"file:///" + b"u" * 1000)])


@seed("warc.semantic__length-mismatch-duplicate-fields")
def _():
    return b"".join([
        warc(b"resource", b"body", b"file:///dup", extra=[
            b"Content-Length: 4", b"WARC-Type: metadata",
            b"WARC-Target-URI: file:///other",
            b"Last-Modified: 2035-01-01T00:00:00Z"]),
        warc(b"warcinfo", b"info with a target", b"file:///info"),
        warc(b"resource", b"this body is longer than announced",
             b"file:///short", length=b"9"),
        warc(b"resource", b"tail", b"file:///tail")])


@seed("warc.malformed__bad-uri-date-and-length")
def _():
    return b"".join([
        warc(b"resource", b"ok", b"file:///ok"),
        warc(b"mystery", b"unknown type", b"file:///mystery"),
        warc(None, b"no type", b"file:///untyped"),
        warc(b"resource", b"spaces", b"file:///has space\tand tab"),
        warc(b"resource", b"no scheme", b"no-scheme-here"),
        warc(b"resource", b"bad date", b"file:///d", date=b"2020-13-45T99:99:99"),
        warc(b"resource", b"bad length", b"file:///l", length=b"-12x")])


@seed("warc.truncated__inside-second-header")
def _():
    one = warc(b"resource", b"complete record", b"file:///a/first")
    two = warc(b"response", HTTP, b"http://example.com/second")
    return one + two[:two.index(b"Content-Length") + 9]


@seed("warc.oversized__content-length-int64-max")
def _():
    return (warc(b"metadata", b"skip me", b"file:///m")
            + warc(b"resource", b"tiny", b"file:///huge",
                   length=b"9223372036854775807"))


# ------------------------------------------------------------------------ lha
def crc16(data):
    crc = 0
    for b in data:
        crc ^= b
        for _i in range(8):
            crc = (crc >> 1) ^ (0xA001 if crc & 1 else 0)
    return crc


DOS_STAMP = (DOS_DATE << 16) | DOS_TIME


def ext_chain(exts, fmt):
    width = struct.calcsize(fmt)
    sizes = [1 + len(d) + width for _t, d in exts] + [0]
    out = struct.pack(fmt, sizes[0])
    for i, (t, d) in enumerate(exts):
        out += bytes([t]) + d + struct.pack(fmt, sizes[i + 1])
    return out


def lha0(name, data, method=b"-lh0-", comp=None):
    comp = data if comp is None else comp
    body = (method + struct.pack("<IIIBBB", len(comp), len(data), DOS_STAMP,
                                 0x20, 0, len(name)) + name
            + struct.pack("<H", crc16(data))
            + b"U\0" + struct.pack("<IHHH", MT, 0o100644, 1000, 1000))
    return bytes([len(body), sum(body) & 255]) + body + comp


def lha1(name, data, method=b"-lh0-", comp=None, exts=(), crc=None, osid=b"U"):
    comp = data if comp is None else comp
    chain = ext_chain(exts, "<H")
    body = (method + struct.pack("<IIIBBB", len(comp) + len(chain) - 2,
                                 len(data), DOS_STAMP, 0x20, 1, len(name)) + name
            + struct.pack("<H", crc16(data) if crc is None else crc)
            + osid + chain[:2])
    return bytes([len(body), sum(body) & 255]) + body + chain[2:] + comp


def lha23(level, data, method=b"-lh0-", comp=None, exts=(), osid=b"U",
          csize=None, osize=None, hsize=None):
    comp = data if comp is None else comp
    exts = [(0, b"\0\0")] + list(exts)
    common = method + struct.pack(
        "<IIIBBH", len(comp) if csize is None else csize,
        len(data) if osize is None else osize, MT, 0x20, level,
        crc16(data)) + osid
    if level == 2:
        chain = ext_chain(exts, "<H")
        total = 2 + len(common) + len(chain)
        if total % 256 == 0:
            chain += b"\0"
            total += 1
        head = struct.pack("<H", total if hsize is None else hsize) + common + chain
        at = 27
    else:
        chain = ext_chain(exts, "<I")
        total = 2 + len(common) + 4 + len(chain)
        head = (struct.pack("<H", 4) + common
                + struct.pack("<I", total if hsize is None else hsize) + chain)
        at = 33
    head = bytearray(head)
    head[at:at + 2] = struct.pack("<H", crc16(head))
    return bytes(head) + comp


def filetime(t):
    return struct.pack("<Q", (t + 11644473600) * 10 ** 7)


@seed("lha.valid__level0-lh5-level1-lh6")
def _():
    a = text(1500, 2)
    b = text(2500, 3)
    return b"".join([
        lha0(b"docs\\five.txt", a, b"-lh5-", lzh(a, 13, 150)),
        lha0(b"stored.txt", b"stored by lz4 method", b"-lz4-"),
        lha1(b"six.txt", b, b"-lh6-", lzh(b, 15),
             exts=[(0x02, b"sub\xffdir\xff"), (0x50, struct.pack("<H", 0o100600)),
                   (0x51, struct.pack("<HH", 100, 1000)),
                   (0x54, struct.pack("<I", MT + 5))]),
        b"\0"])


@seed("lha.valid__level2-lh7-directory-symlink")
def _():
    a = text(3000, 4)
    return b"".join([
        lha23(2, b"", b"-lhd-", exts=[
            (0x02, b"top\xffinner\xff"), (0x50, struct.pack("<H", 0o040755))]),
        lha23(2, a, b"-lh7-", lzh(a, 16), exts=[
            (0x01, b"seven.txt"), (0x02, b"top\xff"),
            (0x40, struct.pack("<H", 0x21)),
            (0x41, filetime(MT - 9) + filetime(MT) + filetime(MT + 9)),
            (0x46, struct.pack("<I", 65001)),
            (0x52, b"group"), (0x53, b"user"), (0x3F, b"a comment")]),
        lha23(2, b"", b"-lhd-", exts=[
            (0x01, b"link|seven.txt"), (0x02, b"top\xff"),
            (0x50, struct.pack("<H", 0o120777))]),
        b"\0"])


@seed("lha.boundary__level3-lh5-tiny-and-max-match")
def _():
    out = []
    for name, data in [(b"empty", b""), (b"one", b"x"), (b"single-code", b"zzz"),
                       (b"max-match", b"a" * 257), (b"over-match", b"b" * 258),
                       (b"window", b"0123456789" + b"-" * 8171 + b"0123456789")]:
        method = b"-lh5-" if data else b"-lh0-"
        out.append(lha23(3, data, method, lzh(data, 13), exts=[(0x01, name)]))
    return b"".join(out) + b"\0"


@seed("lha.semantic__level1-wrong-crc-size-conflict")
def _():
    a = text(600, 5)
    comp = lzh(a, 13)
    return b"".join([
        lha1(b"wrong-crc.txt", a, b"-lh5-", comp, crc=crc16(a) ^ 0x5555),
        lha1(b"base-name", b"two names", exts=[
            (0x01, b"ext-name"), (0x01, b"later-name"),
            (0x50, struct.pack("<H", 0o040755))], osid=b"M"),
        lha23(2, a, b"-lh5-", comp, exts=[
            (0x01, b"sizes.txt"),
            (0x42, struct.pack("<QQ", len(comp), len(a) + 100))]),
        b"\0"])


@seed("lha.malformed__level2-invalid-huffman-table")
def _():
    w = Bits()
    w.put(20, 16)
    w.put(5, 5)
    for n in (1, 1, 1):
        w.put(n, 3)
    w.put(0, 2)
    w.put(1, 3)
    w.put(1, 3)
    w.put(511, 9)
    bad = w.getvalue() + b"\xff" * 24
    return b"".join([
        lha23(2, b"fine", exts=[(0x01, b"fine.txt"), (0x41, b"short")]),
        lha23(2, b"q" * 64, b"-lh5-", bad, exts=[(0x01, b"bad-table")]),
        lha23(2, b"old", b"-lh1-", b"\x12\x34\x56", exts=[(0x01, b"lh1")]),
        b"\x20\x00-lq9-garbage-header"])


@seed("lha.truncated__level1-lh7-in-data")
def _():
    a = text(2000, 6)
    comp = lzh(a, 16)
    full = (lha0(b"whole.txt", b"whole")
            + lha1(b"cut.txt", a, b"-lh7-", comp, exts=[(0x02, b"d\xff")]))
    return full[:-(len(comp) // 2)]


@seed("lha.oversized__level3-64bit-sizes")
def _():
    a = text(400, 7)
    return (lha23(3, a, b"-lh6-", lzh(a, 15), osize=0xFFFFFFFF,
                  csize=0xFFFFFFFF, exts=[
                      (0x01, b"huge.bin"),
                      (0x42, struct.pack("<QQ", 1 << 40, 1 << 41))])
            + lha23(3, b"x", exts=[(0x01, b"big-header")], hsize=0x00FFFFFF))


# ------------------------------------------------------------------------ cab
def cab_sum(data, total=0):
    n = len(data) // 4
    for v in struct.unpack("<%dI" % n, data[:n * 4]):
        total ^= v
    return total ^ int.from_bytes(data[n * 4:], "big")


def cab(folders, files, reserve=None, prev=(), nxt=(), cb_total=None,
        nfiles=None, nblocks=None, bad_sum=False, flags=0):
    """folders: [(type, [(payload, uncompressed size)])]
    files: [(name, size, offset, folder index, attributes)]"""
    extra = b""
    rf = rd = b""
    if reserve is not None:
        rh, rf, rd = reserve
        flags |= 4
        extra += struct.pack("<HBB", len(rh), len(rf), len(rd)) + rh
    if prev:
        flags |= 1
        extra += b"".join(s + b"\0" for s in prev)
    if nxt:
        flags |= 2
        extra += b"".join(s + b"\0" for s in nxt)
    fblob = b"".join(
        struct.pack("<IIHHHH", size, off, idx, DOS_DATE, DOS_TIME, attr)
        + name + b"\0" for name, size, off, idx, attr in files)
    coff_files = 36 + len(extra) + len(folders) * (8 + len(rf))
    pos = coff_files + len(fblob)
    table = b""
    data = b""
    for ctype, blocks in folders:
        table += struct.pack("<IHH", pos + len(data),
                             len(blocks) if nblocks is None else nblocks,
                             ctype) + rf
        for payload, usize in blocks:
            tail = struct.pack("<HH", len(payload), usize) + rd
            csum = cab_sum(tail, cab_sum(payload))
            if bad_sum:
                csum ^= 0x01010101
            data += struct.pack("<I", csum) + tail + payload
    total = pos + len(data)
    head = struct.pack("<4sIIIIIBBHHHHH", b"MSCF", 0,
                       total if cb_total is None else cb_total, 0, coff_files, 0,
                       3, 1, len(folders),
                       len(files) if nfiles is None else nfiles, flags, 4660, 0)
    return head + extra + table + fblob + data


def mszip(data):
    out = []
    for i in range(0, len(data), 32768):
        chunk = data[i:i + 32768]
        if i:
            c = zlib.compressobj(9, zlib.DEFLATED, -15, 8, 0,
                                 zdict=data[i - 32768:i])
        else:
            c = zlib.compressobj(9, zlib.DEFLATED, -15)
        out.append((b"CK" + c.compress(chunk) + c.flush(), len(chunk)))
    return out


@seed("cab.valid__stored-two-folders-reserve")
def _():
    a = b"first stored file"
    b = b"second file"
    c = text(300, 8)
    utf = "dir\\\u00fcml\u00e4ut.txt".encode()
    return cab(
        [(0, [(a + b, len(a + b))]), (0, [(c[:200], 200), (c[200:], 100)])],
        [(b"a.txt", len(a), 0, 0, 0x20), (b"dir\\b.txt", len(b), len(a), 0, 0x01),
         (utf, len(c), 0, 1, 0xA0)],
        reserve=(b"HEADRESV", b"FOLD", b"DATA"))


@seed("cab.valid__mszip-multi-block-dictionary")
def _():
    data = text(1200, 9) * 30
    n = len(data)
    return cab([(1, mszip(data))],
               [(b"one.txt", 1000, 0, 0, 0x20),
                (b"spans-blocks.txt", n - 1000, 1000, 0, 0x20)])


@seed("cab.valid__lzx-verbatim-e8-translation")
def _():
    code = b"".join(b"\x55\x8b\xec\xe8" + struct.pack("<I", 0x100 + i * 16)
                    + b"\x5d\xc3\x90\x90" for i in range(60))
    data = code + text(1500, 10) + b"\0" * 400
    z = Lzx(15, translation=len(data))
    z.compressed(data, 0, 900)
    z.compressed(data, 900, len(data))
    return cab([(3 | 15 << 8, [(z.getvalue(), len(data))])],
               [(b"prog.exe", len(code), 0, 0, 0x60),
                (b"readme.txt", len(data) - len(code), len(code), 0, 0x20)])


@seed("cab.valid__lzx-aligned-and-uncompressed-blocks")
def _():
    data = text(2600, 11)
    z = Lzx(21)
    z.compressed(data, 0, 1500, aligned=True)
    z.stored(data[1500:1801])
    z.compressed(data, 1801, len(data), aligned=True)
    return cab([(3 | 21 << 8, [(z.getvalue(), len(data))])],
               [(b"aligned.txt", len(data), 0, 0, 0x20)])


@seed("cab.boundary__mszip-full-block-and-one-byte")
def _():
    data = b"\0" * 32768 + b"Z"
    return cab([(1, mszip(data))],
               [(b"empty-start", 0, 0, 0, 0x20),
                (b"block-minus-1", 32767, 0, 0, 0x20),
                (b"cross", 2, 32767, 0, 0x20),
                (b"empty-end", 0, 32769, 0, 0x20)])


@seed("cab.boundary__stored-name-length-limits")
def _():
    return cab([(0, [(b"x", 1), (b"yz", 2)])],
               [(b"n", 1, 0, 0, 0), (b"m" * 254, 1, 1, 0, 0xFFFF),
                (b"k" * 255, 1, 2, 0, 0x20), (b"j" * 256, 0, 3, 0, 0x20)],
               reserve=(b"", b"", b"R" * 255))


@seed("cab.semantic__continued-folders-bad-checksum")
def _():
    d = b"continued from another cabinet"
    return cab([(0, [(d, len(d))])],
               [(b"from-prev.txt", 10, 0, 0xFFFD, 0x20),
                (b"overlap.txt", 20, 5, 0, 0x20),
                (b"to-next.txt", 500, 10, 0xFFFE, 0x20),
                (b"prev-and-next.txt", 900, 0, 0xFFFF, 0x20)],
               prev=(b"disk0.cab", b"Disk 0"), nxt=(b"disk2.cab", b"Disk 2"),
               cb_total=77, bad_sum=True)


@seed("cab.malformed__lzx-invalid-block-type")
def _():
    data = text(200, 12)
    z = Lzx(16)
    z.stored(data[:100])
    z.w.put(5, 3)
    z.w.put(100, 24)
    z.w.put(0x5A5A5A5A, 32)
    ok = b"good folder"
    return cab([(0, [(ok, len(ok))]), (3 | 16 << 8, [(z.getvalue(), 200)])],
               [(b"good.txt", len(ok), 0, 0, 0x20),
                (b"first-half.txt", 100, 0, 1, 0x20),
                (b"bad-half.txt", 100, 100, 1, 0x20)])


@seed("cab.truncated__lzx-inside-cfdata")
def _():
    data = text(2000, 13)
    z = Lzx(17)
    z.compressed(data, 0, len(data))
    payload = z.getvalue()
    full = cab([(3 | 17 << 8, [(payload, len(data))])],
               [(b"cut.txt", len(data), 0, 0, 0x20)])
    return full[:-(len(payload) // 3)]


@seed("cab.oversized__huge-file-size-and-block-count")
def _():
    data = text(500, 14)
    return cab([(1, mszip(data))],
               [(b"huge.bin", 0x7FFF8000, 0, 0, 0x20)],
               cb_total=0xFFFFFFFF, nblocks=0xFFFF)


def main():
    if len(sys.argv) != 2:
        print("usage: %s OUTPUT_DIR" % sys.argv[0], file=sys.stderr)
        return 2
    written = 0
    for name, fn in SEEDS:
        try:
            data = fn()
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