```python
#!/usr/bin/env python3
"""Generate seed files for fuzzing libarchive (zip, 7zip, rar, rar5, xar, iso9660)."""
import base64
import bz2
import hashlib
import hmac
import lzma
import os
import random
import sys
import zlib
from struct import pack

M32 = 0xFFFFFFFF
SEEDS = []
TEXT = b"The quick brown fox jumps over the lazy dog.\n"
DOSTIME = 0x58216000          # 2024-01-01 12:00:00
UNIXTIME = 1704110400


def seed(fmt, partition, desc):
    def deco(fn):
        SEEDS.append((f"{fmt}.{partition}__{desc}", fn))
        return fn
    return deco


def crc32(b):
    return zlib.crc32(b) & M32


def garbage(n, key=1):
    return random.Random(key).randbytes(n)


def make_crc_table():
    tab = []
    for i in range(256):
        for _ in range(8):
            i = (i >> 1) ^ (0xEDB88320 if i & 1 else 0)
        tab.append(i)
    return tab


CRCTAB = make_crc_table()


def raw_deflate(b):
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(b) + c.flush()


LZMA1 = {"id": lzma.FILTER_LZMA1, "dict_size": 65536, "lc": 3, "lp": 0, "pb": 2}
LZMA2 = {"id": lzma.FILTER_LZMA2, "dict_size": 65536}
LZMA1_PROPS = b"\x5d" + pack("<I", 65536)


def raw_lzma(b, *filters):
    return lzma.compress(b, format=lzma.FORMAT_RAW, filters=list(filters) or [LZMA1])


# --------------------------------------------------------------------------
# Bit writer, canonical Huffman codes and LZ helpers shared by RAR and RAR5
# --------------------------------------------------------------------------
class Bits:
    """MSB-first bit writer."""

    def __init__(self):
        self.parts = []
        self.n = 0

    def put(self, v, n):
        if n:
            self.parts.append(format(v & ((1 << n) - 1), f"0{n}b"))
            self.n += n

    def align(self):
        self.put(0, -self.n % 8)

    def data(self):
        s = "".join(self.parts)
        s += "0" * (-len(s) % 8)
        return int(s, 2).to_bytes(len(s) // 8, "big") if s else b""


def canon(lens):
    codes, code = {}, 0
    for length in range(1, 16):
        for sym, l in enumerate(lens):
            if l == length:
                codes[sym] = (code, length)
                code += 1
        code <<= 1
    return codes


def put_table(bw, runs):
    """Write the pre-code and the run-length coded code lengths."""
    lens = [0] * 20
    for s in {v for v, _ in runs} | {17}:
        lens[s] = 3
    for l in lens:
        bw.put(l, 4)
    c = canon(lens)
    for v, n in runs:
        bw.put(*c[v])
        n -= 1
        while n >= 11:
            k = min(n, 138)
            bw.put(*c[17])
            bw.put(k - 11, 7)
            n -= k
        for _ in range(n):
            bw.put(*c[v])


def put_dist(bw, off, low, dist):
    d = dist - 1
    if d < 4:
        bw.put(*off[d])
        return
    b = d.bit_length() - 2
    bw.put(*off[2 * (b + 1) + ((d >> b) & 1)])
    x = d & ((1 << b) - 1)
    if b >= 4:
        bw.put(x >> 4, b - 4)
        bw.put(*low[x & 15])
    else:
        bw.put(x, b)


def lz_copy(out, dist, length):
    for _ in range(length):
        out.append(out[-dist])


def undelta(t, channels):
    out = bytearray(len(t))
    p = 0
    for c in range(channels):
        prev = 0
        for i in range(c, len(t), channels):
            prev = (prev - t[p]) & 255
            p += 1
            out[i] = prev
    return bytes(out)


def une8(t, start=0, e9=False):
    out = bytearray(t)
    i = 0
    while i <= len(out) - 5:
        b = out[i]
        i += 1
        if b == 0xE8 or (e9 and b == 0xE9):
            pos = i + start
            addr = int.from_bytes(out[i:i + 4], "little")
            if addr & 0x80000000:
                if not ((addr + pos) & 0x80000000):
                    out[i:i + 4] = pack("<I", (addr + 0x1000000) & M32)
            elif addr < 0x1000000:
                out[i:i + 4] = pack("<I", (addr - pos) & M32)
            i += 4
    return bytes(out)


def unarm(t, start=0):
    out = bytearray(t)
    for i in range(0, len(out) - 3, 4):
        if out[i + 3] == 0xEB:
            v = int.from_bytes(out[i:i + 3], "little") - (i + start) // 4
            out[i:i + 3] = (v & 0xFFFFFF).to_bytes(3, "little")
    return bytes(out)


# --------------------------------------------------------------------------
# ZIP
# --------------------------------------------------------------------------
def zent(name, raw, method=0, comp=None, flags=0, lx=b"", cx=b"", crc=None,
         cs=None, us=None, lcs=None, lus=None, attr=0o100644 << 16, tail=b"",
         ver=20):
    comp = raw if comp is None else comp
    crc = crc32(raw) if crc is None else crc
    cs = len(comp) if cs is None else cs
    us = len(raw) if us is None else us
    lcs = cs if lcs is None else lcs
    lus = us if lus is None else lus
    lcrc = crc
    if flags & 8:
        lcrc = 0
        if lcs != M32:
            lcs = lus = 0
    local = b"PK\3\4" + pack("<HHHIIIIHH", ver, flags, method, DOSTIME, lcrc,
                             lcs, lus, len(name), len(lx)) + name + lx + comp + tail

    def central(off):
        return b"PK\1\2" + pack("<HHHHIIIIHHHHHII", 0x0300 | ver, ver, flags,
                                method, DOSTIME, crc, cs, us, len(name),
                                len(cx), 0, 0, 0, attr, off) + name + cx
    return local, central


def zip_body(ents):
    body, cd = b"", b""
    for local, central in ents:
        cd += central(len(body))
        body += local
    return body, cd


def eocd(n, cdsize, cdoff, comment=b""):
    return b"PK\5\6" + pack("<HHHHIIH", 0, 0, n, n, cdsize, cdoff,
                            len(comment)) + comment


def zipf(ents, comment=b""):
    body, cd = zip_body(ents)
    return body + cd + eocd(len(ents), len(cd), len(body), comment)


def xfield(tag, data):
    return pack("<HH", tag, len(data)) + data


def zipcrypto(pw, plain, check):
    k = [0x12345678, 0x23456789, 0x34567890]

    def update(c):
        k[0] = CRCTAB[(k[0] ^ c) & 255] ^ (k[0] >> 8)
        k[1] = ((k[1] + (k[0] & 255)) * 134775813 + 1) & M32
        k[2] = CRCTAB[(k[2] ^ (k[1] >> 24)) & 255] ^ (k[2] >> 8)

    for c in pw:
        update(c)
    out = bytearray()
    for c in bytes(range(11)) + bytes([check]) + plain:
        t = (k[2] | 2) & 0xFFFF
        out.append(c ^ (((t * (t ^ 1)) >> 8) & 255))
        update(c)
    return bytes(out)


def aes_ctr_le(key, data):
    """AES-CTR with the little-endian counter that WinZip uses."""
    sbox = [0] * 256
    p = q = 1
    while True:
        p = (p ^ (p << 1) ^ (0x1B if p & 0x80 else 0)) & 255
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 255
        if q & 0x80:
            q ^= 9
        x = q
        for r in range(1, 5):
            x ^= ((q << r) | (q >> (8 - r))) & 255
        sbox[p] = x ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63

    def xt(a):
        return ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 255

    nk = len(key) // 4
    rounds = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (rounds + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = [sbox[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = xt(rcon)
        elif nk > 6 and i % nk == 4:
            t = [sbox[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    rk = [sum(w[4 * r:4 * r + 4], []) for r in range(rounds + 1)]

    def block(b):
        s = [a ^ k for a, k in zip(b, rk[0])]
        for r in range(1, rounds + 1):
            s = [sbox[s[(i + 4 * (i % 4)) % 16]] for i in range(16)]
            if r < rounds:
                m = []
                for c in range(0, 16, 4):
                    a = s[c:c + 4]
                    e = a[0] ^ a[1] ^ a[2] ^ a[3]
                    m += [a[i] ^ e ^ xt(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
                s = m
            s = [a ^ k for a, k in zip(s, rk[r])]
        return s

    out = bytearray()
    for n in range(0, len(data), 16):
        ks = block((n // 16 + 1).to_bytes(16, "little"))
        out += bytes(a ^ b for a, b in zip(data[n:n + 16], ks))
    return bytes(out)


@seed("zip", "valid", "stored-deflate-unix-extras")
def _():
    ut = xfield(0x5455, b"\x07" + pack("<III", UNIXTIME, UNIXTIME + 1, UNIXTIME + 2))
    utc = xfield(0x5455, b"\x07" + pack("<I", UNIXTIME))
    ux = xfield(0x7875, b"\x01\x04" + pack("<I", 1000) + b"\x04" + pack("<I", 100))
    uname = "\u00fcber.txt".encode()
    up = xfield(0x7075, b"\x01" + pack("<I", crc32(b"uber.txt")) + uname)
    data = TEXT * 4
    return zipf([
        zent(b"dir/", b"", attr=(0o40755 << 16) | 0x10, lx=ut + ux, cx=utc + ux),
        zent(b"dir/stored.txt", TEXT, lx=ut + ux, cx=utc + ux),
        zent(b"uber.txt", data, 8, raw_deflate(data), lx=up, cx=up),
        zent(b"link", b"dir/stored.txt", attr=0o120777 << 16, lx=ux, cx=ux),
    ], b"archive comment")


@seed("zip", "valid", "streamed-zip64-descriptors")
def _():
    # No end-of-central-directory record, so the streaming reader is selected.
    data = TEXT * 5
    comp = raw_deflate(data)
    z64 = xfield(1, pack("<QQ", 0, 0))
    d64 = b"PK\7\x08" + pack("<IQQ", crc32(data), len(comp), len(data))
    d32 = b"PK\7\x08" + pack("<III", crc32(TEXT), len(TEXT), len(TEXT))
    body, cd = zip_body([
        zent(b"zip64.txt", data, 8, comp, flags=8, lx=z64, lcs=M32, lus=M32,
             tail=d64, ver=45),
        zent(b"stored-descriptor.txt", TEXT, flags=8, tail=d32),
        zent(b"plain.txt", TEXT),
    ])
    return body + cd


@seed("zip", "valid", "bzip2-lzma-xz-methods")
def _():
    data = TEXT * 6
    lz = pack("<BBH", 9, 20, 5) + LZMA1_PROPS + raw_lzma(data)
    return zipf([
        zent(b"a.bz2", data, 12, bz2.compress(data), ver=46),
        zent(b"b.lzma", data, 14, lz, flags=2, ver=63),
        zent(b"c.xz", data, 95, lzma.compress(data), ver=63),
    ])


@seed("zip", "valid", "zipcrypto-and-winzip-aes")
def _():
    data = TEXT * 3
    comp = raw_deflate(data)
    c = crc32(data)
    trad = zipcrypto(b"secret", comp, c >> 24)

    def aes(strength, plain):
        klen = 8 + 8 * strength
        salt = bytes(range(1, klen // 2 + 1))
        dk = hashlib.pbkdf2_hmac("sha1", b"secret", salt, 1000, 2 * klen + 2)
        ct = aes_ctr_le(dk[:klen], plain)
        mac = hmac.new(dk[klen:2 * klen], ct, "sha1").digest()[:10]
        return salt + dk[2 * klen:] + ct + mac

    x256 = xfield(0x9901, pack("<H2sBH", 2, b"AE", 3, 8))
    x128 = xfield(0x9901, pack("<H2sBH", 2, b"AE", 1, 0))
    return zipf([
        zent(b"trad-deflate.txt", data, 8, trad, flags=1),
        zent(b"trad-stored.txt", TEXT, 0,
             zipcrypto(b"secret", TEXT, crc32(TEXT) >> 24), flags=1),
        zent(b"aes256-deflate.txt", data, 99, aes(3, comp), flags=1, crc=0,
             lx=x256, cx=x256, ver=51),
        zent(b"aes128-stored.txt", TEXT, 99, aes(1, TEXT), flags=1, crc=0,
             lx=x128, cx=x128, ver=51),
    ])


@seed("zip", "boundary", "eocd-at-search-window-limit")
def _():
    # The end record starts exactly 16384 bytes before the end of the file.
    return zipf([zent(b"a", b"x"), zent(b"empty", b"", 8, raw_deflate(b""))],
                b"c" * (16384 - 22))


@seed("zip", "boundary", "zip64-sentinel-sizes")
def _():
    lx = xfield(1, pack("<QQ", len(TEXT), len(TEXT)))
    cx = xfield(1, pack("<QQQ", len(TEXT), len(TEXT), 0))
    local, _c = zent(b"z64", TEXT, lx=lx, cs=M32, us=M32, ver=45)
    _l, central = zent(b"z64", TEXT, cx=cx, cs=M32, us=M32, ver=45)
    cd = central(M32)
    end64 = b"PK\6\6" + pack("<QHHIIQQQQ", 44, 45, 45, 0, 0, 1, 1, len(cd),
                             len(local))
    loc = b"PK\6\7" + pack("<IQI", 0, len(local) + len(cd), 1)
    return local + cd + end64 + loc + eocd(0xFFFF, M32, M32)


@seed("zip", "semantic", "local-central-mismatch")
def _():
    data = TEXT * 3
    comp = raw_deflate(data)
    return zipf([
        zent(b"crc.txt", TEXT, crc=0x12345678),
        zent(b"sizes.txt", data, 8, comp, lcs=len(comp) - 5, lus=7),
        zent(b"dir/", TEXT, attr=0o100644 << 16),
        zent(b"short.txt", data, 8, comp, us=len(data) - 20),
    ])


@seed("zip", "malformed", "bad-lzma-props-and-extra")
def _():
    lz = pack("<BBH", 9, 20, 6) + b"\xff" + LZMA1_PROPS + raw_lzma(TEXT)
    bad = pack("<HH", 0x5455, 200) + b"\x07\0\0"
    return zipf([
        zent(b"lzma", TEXT, 14, lz, flags=2, ver=63),
        zent(b"ppmd", TEXT, 98, pack("<H", 0x3000) + garbage(40), ver=63),
        zent(b"method", TEXT, 77),
        zent(b"extra", TEXT, lx=bad, cx=bad),
    ])


@seed("zip", "truncated", "deflate-stream-cut")
def _():
    data = garbage(300, 2) + TEXT * 4
    local, _c = zent(b"cut.bin", data, 8, raw_deflate(data))
    return zent(b"first.txt", TEXT)[0] + local[:200]


@seed("zip", "oversized", "ppmd8-256m-model")
def _():
    # Order 16, 256 MiB model, 1 TiB announced through the ZIP64 extra field.
    comp = pack("<H", 0x0FFF) + b"\x12\x34\x56\x78" + garbage(300, 3)
    x = xfield(1, pack("<QQ", 1 << 40, len(comp)))
    return zipf([zent(b"huge.ppmd", b"", 98, comp, crc=1, cs=M32, us=M32,
                      lx=x, cx=x, ver=63)])


# --------------------------------------------------------------------------
# 7-Zip
# --------------------------------------------------------------------------
def num7(n):
    for i in range(8):
        if n < 1 << (7 * (i + 1)):
            first = ((0xFF00 >> i) & 0xFF) | (n >> (8 * i))
            return bytes([first]) + (n & ((1 << (8 * i)) - 1)).to_bytes(i, "little")
    return b"\xff" + n.to_bytes(8, "little")


def wide7(n):
    return b"\xff" + n.to_bytes(8, "little")


def sevenz(packed, header):
    start = pack("<QQI", len(packed), len(header), crc32(header))
    return (b"7z\xbc\xaf\x27\x1c\0\4" + pack("<I", crc32(start)) + start +
            packed + header)


def coder(cid, props=b"", nin=1, nout=1):
    cid = bytes.fromhex(cid)
    cplx = (nin, nout) != (1, 1)
    out = bytes([len(cid) | (0x10 if cplx else 0) | (0x20 if props else 0)]) + cid
    if cplx:
        out += num7(nin) + num7(nout)
    if props:
        out += num7(len(props)) + props
    return out


def folder(coders, binds=(), packed=()):
    out = num7(len(coders)) + b"".join(coders)
    for i, o in binds:
        out += num7(i) + num7(o)
    return out + b"".join(num7(p) for p in packed)


def streams(packs, folders, subs=None, crcs=None, n=num7):
    """folders: [(bytes, [unpack sizes])]; subs: (counts, sizes, crcs)."""
    out = b"\x06" + n(0) + n(len(packs)) + b"\x09" + b"".join(map(n, packs)) + b"\0"
    out += b"\x07\x0b" + n(len(folders)) + b"\0" + b"".join(f for f, _ in folders)
    out += b"\x0c" + b"".join(n(s) for _, sizes in folders for s in sizes)
    if crcs:
        out += b"\x0a\x01" + b"".join(pack("<I", c) for c in crcs)
    out += b"\0"
    if subs:
        counts, sizes, digests = subs
        out += b"\x08\x0d" + b"".join(map(n, counts))
        if sizes:
            out += b"\x09" + b"".join(map(n, sizes))
        out += b"\x0a\x01" + b"".join(pack("<I", c) for c in digests) + b"\0"
    return out + b"\0"


def bitvec(flags):
    bw = Bits()
    for f in flags:
        bw.put(int(f), 1)
    return bw.data()


def files7(names, empty=None, emptyfile=None, attrs=None, times=False, dummy=0):
    def prop(t, b):
        return bytes([t]) + num7(len(b)) + b

    out = b"\x05" + num7(len(names))
    if empty:
        out += prop(0x0E, bitvec(empty))
        if emptyfile:
            out += prop(0x0F, bitvec(emptyfile))
    if dummy:
        out += prop(0x19, bytes(dummy))
    out += prop(0x11, b"\0" + b"".join((x + "\0").encode("utf-16-le") for x in names))
    if times:
        ft = (UNIXTIME + 11644473600) * 10000000
        for t in (0x12, 0x13, 0x14):
            out += prop(t, b"\1\0" + b"".join(pack("<Q", ft + i * 12345678)
                                              for i in range(len(names))))
    if attrs:
        out += prop(0x15, b"\1\0" + b"".join(pack("<I", a) for a in attrs))
    return out + b"\0"


def unix_attr(mode, dos=0x20):
    return (mode << 16) | 0x8000 | dos


def header7(st, fi):
    return b"\x01" + (b"\x04" + st if st else b"") + fi + b"\0"


def bcj2(data):
    """BCJ2 encoder: returns the main, call, jump and range coder streams."""
    main, call, jump, rc = bytearray(), bytearray(), bytearray(), bytearray()
    probs = [1024] * 258
    st = {"low": 0, "range": M32, "cache": 0, "pend": 1}

    def shift():
        low = st["low"]
        if low < 0xFF000000 or low > M32:
            carry = low >> 32
            rc.append((st["cache"] + carry) & 255)
            rc.extend([(0xFF + carry) & 255] * (st["pend"] - 1))
            st["pend"] = 0
            st["cache"] = (low >> 24) & 255
        st["pend"] += 1
        st["low"] = (low & 0x00FFFFFF) << 8

    def encode(k, bit):
        bound = (st["range"] >> 11) * probs[k]
        if bit:
            st["low"] += bound
            st["range"] -= bound
            probs[k] -= probs[k] >> 5
        else:
            st["range"] = bound
            probs[k] += (2048 - probs[k]) >> 5
        while st["range"] < 1 << 24:
            st["range"] = (st["range"] << 8) & M32
            shift()

    i = prev = 0
    while i < len(data):
        b = data[i]
        main.append(b)
        i += 1
        if (b & 0xFE) == 0xE8 or (prev == 0x0F and (b & 0xF0) == 0x80):
            if i >= len(data):
                break
            conv = i + 4 <= len(data) and data[i + 3] in (0, 255)
            encode(prev if b == 0xE8 else 256 if b == 0xE9 else 257, conv)
            if conv:
                dest = int.from_bytes(data[i:i + 4], "little")
                dst = call if b == 0xE8 else jump
                dst += pack(">I", (dest + i + 4) & M32)
                prev = data[i + 3]
                i += 4
                continue
        prev = b
    for _ in range(5):
        shift()
    return bytes(main), bytes(call), bytes(jump), bytes(rc)


def x86_code(n=12):
    out = b""
    for i in range(n):
        out += b"\x55\x89\xe5\xe8" + pack("<I", 0x100 + i * 16)
        out += b"\x90\xe9" + pack("<i", -64 - i) + b"\x0f\x84" + pack("<I", 32 + i)
        out += b"\xe8\x11\x22\x33\x44\xc3"
    return out + b"\x90" * 16


@seed("7zip", "valid", "lzma-solid-empty-files-dirs")
def _():
    a, b = TEXT * 3, b"second file\n" * 5
    p = raw_lzma(a + b)
    st = streams([len(p)], [(folder([coder("030101", LZMA1_PROPS)]), [len(a + b)])],
                 ([2], [len(a)], [crc32(a), crc32(b)]))
    fi = files7(["dir", "dir/a.txt", "empty", "dir/b.txt"],
                [1, 0, 1, 0], [0, 1],
                [unix_attr(0o40755, 0x10), unix_attr(0o100644),
                 unix_attr(0o100600), unix_attr(0o100755)], times=True)
    return sevenz(p, header7(st, fi))


@seed("7zip", "valid", "encoded-header-delta-lzma2")
def _():
    data = bytes((i * 3 + (i % 4) * 50) & 255 for i in range(600))
    p = raw_lzma(data, {"id": lzma.FILTER_DELTA, "dist": 4}, LZMA2)
    st = streams([len(p)],
                 [(folder([coder("21", b"\x08"), coder("03", b"\x03")], [(1, 0)]),
                   [len(data), len(data)])], ([1], [], [crc32(data)]))
    hdr = header7(st, files7(["delta.bin"], attrs=[0x20], times=True))
    hp = raw_lzma(hdr)
    enc = b"\x17" + b"\x06" + num7(len(p)) + b"\x01\x09" + num7(len(hp)) + b"\0"
    enc += b"\x07\x0b\x01\0" + folder([coder("030101", LZMA1_PROPS)])
    enc += b"\x0c" + num7(len(hdr)) + b"\x0a\x01" + pack("<I", crc32(hdr)) + b"\0\0"
    return sevenz(p + hp, enc)


@seed("7zip", "valid", "bcj2-four-streams")
def _():
    data = x86_code()
    main, call, jump, rc = bcj2(data)
    parts = [raw_lzma(main), call, jump, rc]
    f = folder([coder("030101", LZMA1_PROPS), coder("0303011b", nin=4)],
               [(1, 0)], [0, 2, 3, 4])
    st = streams([len(x) for x in parts], [(f, [len(main), len(data)])],
                 ([1], [], [crc32(data)]))
    return sevenz(b"".join(parts),
                  header7(st, files7(["prog.exe"], attrs=[unix_attr(0o100755)])))


@seed("7zip", "valid", "copy-deflate-bzip2-bcj-folders")
def _():
    code, data = x86_code(), TEXT * 4
    target = b"copy.txt"
    x86 = {"id": lzma.FILTER_X86}
    items = [
        ("copy.txt", TEXT, TEXT, [coder("00")]),
        ("deflate.txt", data, raw_deflate(data), [coder("040108")]),
        ("bzip2.txt", data, bz2.compress(data), [coder("040202")]),
        ("bcj-lzma1.exe", code, raw_lzma(code, x86, LZMA1),
         [coder("030101", LZMA1_PROPS), coder("03030103")]),
        ("bcj-lzma2.exe", code, raw_lzma(code, x86, LZMA2),
         [coder("21", b"\x08"), coder("03030103")]),
        ("link", target, target, [coder("00")]),
    ]
    folders = [(folder(c, [(1, 0)] if len(c) == 2 else []), [len(raw)] * len(c))
               for _, raw, _, c in items]
    st = streams([len(i[2]) for i in items], folders,
                 ([1] * len(items), [], [crc32(i[1]) for i in items]))
    attrs = [unix_attr(0o100644)] * 5 + [unix_attr(0o120777)]
    return sevenz(b"".join(i[2] for i in items),
                  header7(st, files7([i[0] for i in items], attrs=attrs)))


@seed("7zip", "boundary", "wide-numbers-zero-substreams")
def _():
    # Every number uses the 9-byte form; the first folder holds no file.
    f = folder([coder("00")])
    st = streams([1, len(TEXT)], [(f, [1]), (f, [len(TEXT)])],
                 ([0, 1], [], [crc32(TEXT)]), n=wide7)
    return sevenz(b"x" + TEXT, header7(st, files7(["f"], dummy=1)))


@seed("7zip", "boundary", "nine-empty-entries-bitvector")
def _():
    # Nine flags need one bit more than a byte. No streams at all.
    names = [f"e{i}" for i in range(9)]
    fi = files7(names, [1] * 9, [1, 0, 1, 1, 1, 1, 1, 1, 1],
                [0x20, 0x10] + [0x21] * 7, times=True)
    return sevenz(b"", header7(b"", fi))


@seed("7zip", "semantic", "wrong-crc-and-substream-sizes")
def _():
    data = TEXT * 4
    p = raw_lzma(data)
    st = streams([len(p)],
                 [(folder([coder("030101", LZMA1_PROPS)]), [len(data) + 40])],
                 ([2], [len(data) - 3], [0xDEADBEEF, 0]))
    fi = files7(["a", "b", "dir"], [0, 0, 1], [0],
                [0x10, 0x20, unix_attr(0o100644)])
    return sevenz(p, header7(st, fi))


@seed("7zip", "malformed", "cyclic-bind-pair")
def _():
    p = raw_lzma(TEXT)
    f = folder([coder("030101", LZMA1_PROPS), coder("03030103")], [(0, 0)])
    st = streams([len(p)], [(f, [len(TEXT)] * 2)], ([1], [], [crc32(TEXT)]))
    return sevenz(p, header7(st, files7(["loop"])))


@seed("7zip", "truncated", "lzma-stream-cut")
def _():
    # The container matches the shortened stream, so the decoder is reached.
    data = garbage(400, 4) + TEXT * 4
    p = raw_lzma(data)[:250]
    st = streams([len(p)], [(folder([coder("030101", LZMA1_PROPS)]), [len(data)])],
                 ([2], [100], [crc32(data[:100]), crc32(data[100:])]))
    return sevenz(p, header7(st, files7(["head", "rest"])))


@seed("7zip", "oversized", "ppmd-256m-model-1tib")
def _():
    p = b"\0" + b"\x21\x43\x65\x87" + garbage(300, 5)
    props = b"\x10" + pack("<I", 1 << 28)
    st = streams([len(p)], [(folder([coder("030401", props)]), [1 << 40])],
                 ([1], [], [0]))
    return sevenz(p, header7(st, files7(["huge"])))


# --------------------------------------------------------------------------
# RAR 1.5 - 4
# --------------------------------------------------------------------------
RAR3_SIG = b"Rar!\x1a\x07\0"
LEN_BASE = [0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56,
            64, 80, 96, 112, 128, 160, 192, 224]
LEN_BITS = [0] * 8 + [1] * 4 + [2] * 4 + [3] * 4 + [4] * 4 + [5] * 4


def h3(typ, flags, body=b"", data=b""):
    h = pack("<BHH", typ, flags, 7 + len(body)) + body
    return pack("<H", crc32(h) & 0xFFFF) + h + data


def main3(flags=0):
    return h3(0x73, flags, bytes(6))


END3 = h3(0x7B, 0x4000)


def file3(name, data, content=None, method=0x30, flags=0, attr=0o100644,
          crc=None, packed=None, unp=None, high=None, ext=b""):
    content = data if content is None else content
    crc = crc32(content) if crc is None else crc
    packed = len(data) if packed is None else packed
    unp = len(content) if unp is None else unp
    body = pack("<IIBIIBBHI", packed & M32, unp & M32, 3, crc, DOSTIME, 29,
                method, len(name), attr)
    if high is not None:
        flags |= 0x100
        body += pack("<II", *high)
    return h3(0x74, flags | 0x8000, body + name + ext, data)


class Lz3:
    MAIN, OFF = canon([9] * 299), canon([6] * 60)
    LOW, LEN = canon([5] * 17), canon([5] * 28)

    def __init__(self):
        self.bw = Bits()
        self.out = bytearray()
        self.old = []
        self.last = 0
        self.table()

    def table(self):
        self.bw.align()
        self.bw.put(0, 2)     # LZ block, do not keep the previous table
        put_table(self.bw, [(9, 299), (6, 60), (5, 45)])

    def lit(self, data):
        for b in data:
            self.bw.put(*self.MAIN[b])
        self.out += data

    def length(self, value, codes, first):
        i = max(k for k, b in enumerate(LEN_BASE) if b <= value)
        self.bw.put(*codes[first + i])
        self.bw.put(value - LEN_BASE[i], LEN_BITS[i])

    def copy(self, dist, length):
        lz_copy(self.out, dist, length)
        self.last = length

    def match(self, dist, length):
        self.length(length - 3 - (dist >= 0x2000) - (dist >= 0x40000), self.MAIN, 271)
        put_dist(self.bw, self.OFF, self.LOW, dist)
        self.old = [dist] + self.old[:3]
        self.copy(dist, length)

    def again(self):
        self.bw.put(*self.MAIN[258])
        self.copy(self.old[0], self.last)

    def rep(self, i, length):
        self.bw.put(*self.MAIN[259 + i])
        self.length(length - 2, self.LEN, 0)
        dist = self.old.pop(i)
        self.old.insert(0, dist)
        self.copy(dist, length)

    def short(self, dist):
        self.bw.put(*self.MAIN[263])
        self.bw.put(dist - 1, 2)
        self.old = [dist] + self.old[:3]
        self.copy(dist, 2)

    def new_table(self):
        self.bw.put(*self.MAIN[256])
        self.bw.put(1, 1)
        self.table()

    def filter(self, code, blocklen, reg0=None):
        b = Bits()

        def number(v):
            if v < 16:
                b.put(0, 2), b.put(v, 4)
            elif v < 256:
                b.put(1, 2), b.put(v, 8)
            elif v < 65536:
                b.put(2, 2), b.put(v, 16)
            else:
                b.put(3, 2), b.put(v, 32)

        flags = 0xA0
        number(0)             # reset the program list, then define a program
        number(0)             # the block starts at the current position
        number(blocklen)
        if reg0 is not None:
            flags |= 0x10
            b.put(1, 7)
            number(reg0)
        number(len(code))
        for c in code:
            b.put(c, 8)
        raw = b.data() + b"\0"
        self.bw.put(*self.MAIN[257])
        if len(raw) <= 6:
            self.bw.put(flags | (len(raw) - 1), 8)
        elif len(raw) <= 262:
            self.bw.put(flags | 6, 8)
            self.bw.put(len(raw) - 7, 8)
        else:
            self.bw.put(flags | 7, 8)
            self.bw.put(len(raw), 16)
        for c in raw:
            self.bw.put(c, 8)

    def finish(self):
        self.bw.put(*self.MAIN[256])
        self.bw.put(0, 2)
        return self.bw.data() + b"\0\0"


def forge_program(length, want):
    """Build VM bytecode with the length and CRC-32 of a standard RAR filter.

    libarchive recognises the filters by this fingerprint. Byte 0 must also be
    the XOR of all the others, and the top bit of byte 1 must be clear."""
    rev = {t >> 24: i for i, t in enumerate(CRCTAB)}
    for n in range(1 << 18):
        body = bytes([n & 255, 0]) + (n >> 8).to_bytes(3, "little") + bytes(length - 9)
        t, idx = want ^ M32, []
        for _ in range(4):
            i = rev[t >> 24]
            idx.append(i)
            t = ((t ^ CRCTAB[i]) << 8) & M32
        state = crc32(body) ^ M32
        tail = bytearray()
        for i in reversed(idx):
            tail.append((state ^ i) & 255)
            state = CRCTAB[i] ^ (state >> 8)
        code = body + bytes(tail)
        x = 0
        for c in code[1:]:
            x ^= c
        if x == code[0] and crc32(code) == want:
            return code
    raise ValueError("no program found")


def prog_delta():
    return forge_program(29, 0x0E06077D)


def prog_e8():
    return forge_program(53, 0xAD576887)


def e8_input():
    out = b""
    for i in range(10):
        out += b"\x55\xe8" + pack("<I", 0x200 + i) + b"\x90\xe8" + pack("<i", -3 - i)
        out += b"\xe9" + pack("<I", 0x300 + i)
    return out + b"\xc3" * 8


@seed("rar", "valid", "stored-exttime-unicode-symlink")
def _():
    ext = pack("<H", 0xB8A0) + b"\1\2\3" + pack("<I", DOSTIME) + pack("<I", DOSTIME) + b"\4\5"
    uni = b"__.txt\0" + b"\x04" + b"\x50\x34\x30.t" + b"\x00xt"
    return (RAR3_SIG + main3() +
            file3(b"dir", b"", flags=0xE0, attr=0o40755) +
            file3(b"dir\\time.txt", TEXT, flags=0x1000, ext=ext) +
            file3(uni, TEXT, flags=0x200) +
            file3(b"link", b"dir/time.txt", attr=0o120777) + END3)


@seed("rar", "valid", "lz-matches-two-tables")
def _():
    z = Lz3()
    z.lit(TEXT)
    z.match(len(TEXT), 30)
    z.match(4, 9)
    z.again()
    z.rep(1, 12)
    z.short(3)
    z.new_table()
    z.lit(b"second table ")
    z.match(60, 100)
    z.rep(2, 5)
    return (RAR3_SIG + main3() +
            file3(b"lz.txt", z.finish(), bytes(z.out), 0x33) + END3)


@seed("rar", "valid", "vm-filters-delta-e8")
def _():
    t = bytes((i * 7) & 31 for i in range(120))
    d = Lz3()
    d.filter(prog_delta(), len(t), 3)
    d.lit(t)
    c = e8_input()
    e = Lz3()
    e.filter(prog_e8(), len(c))
    e.lit(c)
    return (RAR3_SIG + main3() +
            file3(b"delta.bin", d.finish(), undelta(t, 3), 0x35) +
            file3(b"e8.bin", e.finish(), une8(c), 0x35) + END3)


@seed("rar", "valid", "split-across-volumes")
def _():
    data = TEXT * 4
    a, b = data[:70], data[70:]
    return (RAR3_SIG + main3(0x0111) +
            file3(b"split.txt", a, flags=0x02, unp=len(data)) +
            h3(0x7B, 0x4001) +
            RAR3_SIG + main3(0x0011) +
            file3(b"split.txt", b, data, flags=0x01) + END3)


@seed("rar", "boundary", "empty-file-long-name-large-flag")
def _():
    return (RAR3_SIG + main3() +
            file3(b"e", b"") +
            file3(b"o", b"1", high=(0, 0)) +
            file3(b"d/" + b"n" * 2045, b"22") + END3)


@seed("rar", "boundary", "delta-filter-max-block")
def _():
    size = 0x1E000            # half of the VM work area: the largest delta block
    z = Lz3()
    z.filter(prog_delta(), size, 4)
    z.lit(b"\x01")
    left = size - 1
    while left:
        n = min(left, 258)
        if 0 < left - n < 3:
            n -= 3
        z.match(1, n)
        left -= n
    return (RAR3_SIG + main3() +
            file3(b"max.bin", z.finish(), undelta(bytes(z.out), 4), 0x33) + END3)


@seed("rar", "semantic", "stored-size-and-crc-mismatch")
def _():
    return (RAR3_SIG + main3(0x0008) +
            file3(b"short.txt", TEXT, unp=len(TEXT) + 50) +
            file3(b"crc.txt", TEXT, crc=0x11111111) +
            file3(b"dir", TEXT, flags=0xE0, attr=0o100644) + END3)


@seed("rar", "malformed", "ppmd-block-without-model")
def _():
    # A PPMd block that reuses a model although none was set up before.
    return (RAR3_SIG + main3() +
            file3(b"ppmd.bin", b"\x80" + garbage(60, 6), TEXT, 0x33) + END3)


@seed("rar", "truncated", "lz-data-cut")
def _():
    z = Lz3()
    z.lit(TEXT * 2)
    z.match(45, 60)
    z.new_table()
    z.lit(TEXT)
    full = file3(b"cut.txt", z.finish(), bytes(z.out), 0x33)
    return RAR3_SIG + main3() + file3(b"ok.txt", TEXT) + full[:-50]


@seed("rar", "oversized", "ppmd-64m-model-huge-size")
def _():
    # New model, order 64, 64 MiB; the unpacked size is close to 2^40.
    p = b"\xbf\x3f" + b"\x12\x34\x56\x78" + garbage(300, 7)
    return (RAR3_SIG + main3() +
            file3(b"huge.bin", p, b"", 0x35, unp=M32, high=(0, 0xFF)) + END3)


# --------------------------------------------------------------------------
# RAR 5
# --------------------------------------------------------------------------
RAR5_SIG = b"Rar!\x1a\x07\x01\0"


def vint(n):
    out = bytearray()
    while True:
        b = n & 127
        n >>= 7
        out.append(b | (128 if n else 0))
        if not n:
            return bytes(out)


def b5(typ, fields, extra=b"", data=None, flags=0, size=None, badcrc=False):
    flags |= (1 if extra else 0) | (2 if data is not None else 0)
    body = vint(typ) + vint(flags)
    if extra:
        body += vint(len(extra))
    if data is not None:
        body += vint(len(data) if size is None else size)
    body += fields + extra
    body = vint(len(body)) + body
    return pack("<I", crc32(body) ^ (M32 if badcrc else 0)) + body + (data or b"")


def main5(flags=0, extra=b""):
    return b5(1, vint(flags), extra)


END5 = b5(5, vint(0), flags=4)


def rec5(typ, data):
    body = vint(typ) + data
    return vint(len(body)) + body


def file5(name, data, content=None, method=0, dic=0, solid=0, extra=b"",
          attr=0o100644, fflags=6, unp=None, crc=None, typ=2, size=None,
          badcrc=False):
    content = data if content is None else content
    f = vint(fflags) + vint(len(content) if unp is None else unp) + vint(attr)
    if fflags & 2:
        f += pack("<I", UNIXTIME)
    if fflags & 4:
        f += pack("<I", crc32(content) if crc is None else crc)
    f += vint(solid << 6 | method << 7 | dic << 10) + vint(1) + vint(len(name)) + name
    return b5(typ, f, extra, data, size=size, badcrc=badcrc)


def blake2sp(data):
    def node(offset, depth, last):
        return hashlib.blake2s(digest_size=32, fanout=8, depth=2, leaf_size=0,
                               node_offset=offset, node_depth=depth,
                               inner_size=32, last_node=last)
    leaves = [node(i, 0, i == 7) for i in range(8)]
    for n in range(0, len(data), 64):
        leaves[(n // 64) % 8].update(data[n:n + 64])
    root = node(0, 1, True)
    for leaf in leaves:
        root.update(leaf.digest())
    return root.digest()


class Lz5:
    MAIN, OFF = canon([9] * 306), canon([6] * 64)
    LOW, LEN = canon([4] * 16), canon([6] * 44)

    def __init__(self, history=b""):
        self.out = bytearray(history)
        self.base = len(history)
        self.blocks = b""
        self.old = []
        self.last = 0
        self.open(True)

    def open(self, table):
        self.bw = Bits()
        self.has_table = table
        if table:
            put_table(self.bw, [(9, 306), (6, 64), (4, 16), (6, 44)])

    def close(self, last):
        data = self.bw.data()
        n = 1 if len(data) < 256 else 2 if len(data) < 65536 else 3
        size = len(data).to_bytes(n, "little")
        f = (((self.bw.n - 1) % 8) | (n - 1) << 3 | (0x40 if last else 0) |
             (0x80 if self.has_table else 0))
        check = 0x5A ^ f
        for b in size:
            check ^= b
        self.blocks += bytes([f, check]) + size + data

    def next(self, table):
        self.close(False)
        self.open(table)

    def lit(self, data):
        for b in data:
            self.bw.put(*self.MAIN[b])
        self.out += data

    def length(self, v, codes, first):
        if v < 8:
            self.bw.put(*codes[first + v])
            return
        b = v.bit_length() - 3
        self.bw.put(*codes[first + 4 * (b + 1) + ((v >> b) & 3)])
        self.bw.put(v, b)

    def copy(self, dist, length):
        lz_copy(self.out, dist, length)
        self.last = length

    def match(self, dist, length):
        adjust = (dist > 0x100) + (dist > 0x2000) + (dist > 0x40000)
        self.length(length - 2 - adjust, self.MAIN, 262)
        put_dist(self.bw, self.OFF, self.LOW, dist)
        self.old = [dist] + self.old[:3]
        self.copy(dist, length)

    def again(self):
        self.bw.put(*self.MAIN[257])
        self.copy(self.old[0], self.last)

    def rep(self, i, length):
        self.bw.put(*self.MAIN[258 + i])
        self.length(length - 2, self.LEN, 0)
        dist = self.old.pop(i)
        self.old.insert(0, dist)
        self.copy(dist, length)

    def filter(self, typ, length, channels=1, start=0):
        self.bw.put(*self.MAIN[256])
        for v in (start, length):
            n = max(1, (v.bit_length() + 7) // 8)
            self.bw.put(n - 1, 2)
            for b in v.to_bytes(n, "little"):
                self.bw.put(b, 8)
        self.bw.put(typ, 3)
        if typ == 0:
            self.bw.put(channels - 1, 5)

    def finish(self):
        self.close(True)
        return self.blocks

    def content(self):
        return bytes(self.out[self.base:])


@seed("rar5", "valid", "stored-all-extra-records")
def _():
    data = TEXT * 12
    ft = (UNIXTIME + 11644473600) * 10000000
    extra = rec5(2, vint(0) + blake2sp(data))
    extra += rec5(3, vint(0x0E) + pack("<QQQ", ft, ft + 10, ft + 20))
    extra += rec5(4, vint(0) + vint(3))
    extra += rec5(6, vint(15) + b"\x04user" + b"\x05group" + vint(1000) + vint(100))
    unix_times = rec5(3, vint(0x1F) + pack("<III", UNIXTIME, UNIXTIME, UNIXTIME) +
                      pack("<III", 1, 2, 3))

    def redir(t, target, flags=0):
        return rec5(5, vint(t) + vint(flags) + vint(len(target)) + target)

    return (RAR5_SIG + main5() +
            file5(b"dir", b"", fflags=3, attr=0o40755, extra=unix_times) +
            file5(b"dir/full.txt", data, extra=extra) +
            file5(b"symlink", b"", extra=redir(1, b"dir/full.txt"), attr=0o120777) +
            file5(b"hardlink", b"", extra=redir(4, b"dir/full.txt")) + END5)


@seed("rar5", "valid", "lz-distance-cache-blocks")
def _():
    z = Lz5()
    z.lit(TEXT)
    z.match(45, 20)
    z.match(3, 7)
    z.again()
    z.rep(1, 15)
    z.next(False)             # second block reuses the Huffman tables
    z.lit(b"block two ")
    z.match(80, 200)
    z.match(300, 40)
    z.next(True)
    z.lit(b"block three")
    z.rep(2, 9)
    return (RAR5_SIG + main5() +
            file5(b"lz.txt", z.finish(), z.content(), method=3) + END5)


@seed("rar5", "valid", "filters-delta-e8e9-arm")
def _():
    t1 = bytes((i * 5) & 15 for i in range(120))
    t2 = (e8_input() + bytes(8))[:-(len(e8_input()) % 4) or None]
    t2 += bytes(-len(t2) % 4)
    t3 = b"".join(pack("<I", 0xEB000400 + i) + pack("<I", 0xE1A00000)
                  for i in range(12))
    z = Lz5()
    z.filter(0, len(t1), 4)
    z.lit(t1)
    z.filter(2, len(t2))
    z.lit(t2)
    z.filter(3, len(t3))
    z.lit(t3)
    z.lit(TEXT)
    s2 = len(t1)
    s3 = s2 + len(t2)
    content = undelta(t1, 4) + une8(t2, s2, True) + unarm(t3, s3) + TEXT
    return (RAR5_SIG + main5() +
            file5(b"filters.bin", z.finish(), content, method=5) + END5)


@seed("rar5", "valid", "solid-with-comment-and-locator")
def _():
    a = Lz5()
    a.lit(TEXT)
    a.match(45, 45)
    b = Lz5(bytes(a.out))
    b.match(90, 44)           # refers to the window of the first file
    b.lit(b" again\n")
    locator = rec5(1, vint(1) + vint(0))
    return (RAR5_SIG + main5(4, locator) +
            file5(b"CMT", b"a comment\0", typ=3, fflags=4) +
            file5(b"one.txt", a.finish(), a.content(), method=2) +
            file5(b"two.txt", b.finish(), b.content(), method=2, solid=1) + END5)


@seed("rar5", "boundary", "filter-min-length-max-channels")
def _():
    t1, t2 = b"\x01\x02\x03\x04", bytes(range(33))
    z = Lz5()
    z.filter(0, 4, 32)
    z.lit(t1)
    z.filter(0, 33, 32)
    z.lit(t2)
    z.lit(b"z")
    return (RAR5_SIG + main5() +
            file5(b"min.bin", z.finish(), undelta(t1, 32) + undelta(t2, 32) + b"z",
                  method=1) + END5)


@seed("rar5", "boundary", "name-length-2047-2048")
def _():
    return (RAR5_SIG + main5() + file5(b"z", b"") +
            file5(b"n" * 2047, b"1") + file5(b"m" * 2048, b"2") + END5)


@seed("rar5", "semantic", "wrong-hashes-and-unpacked-size")
def _():
    z = Lz5()
    z.lit(TEXT)
    z.match(45, 90)
    return (RAR5_SIG + main5() +
            file5(b"hash.txt", TEXT, extra=rec5(2, vint(0) + bytes(32)), crc=1) +
            file5(b"stored.txt", TEXT, unp=10) +
            file5(b"short.txt", z.finish(), z.content(), method=3, unp=50,
                  badcrc=True) + END5)


@seed("rar5", "malformed", "huffman-repeat-without-previous")
def _():
    bw = Bits()
    lens = [0] * 20
    lens[9] = lens[16] = 1
    for l in lens:
        bw.put(l, 4)
    bw.put(1, 1)              # symbol 16 "repeat previous" comes first
    bw.put(0, 3)
    bw.put(0, 200)
    z = Lz5()
    z.bw = bw
    return (RAR5_SIG + main5() +
            file5(b"bad.bin", z.finish(), TEXT, method=3) + END5)


@seed("rar5", "truncated", "second-block-cut")
def _():
    z = Lz5()
    z.lit(TEXT)
    z.next(True)
    z.lit(TEXT * 2)
    z.match(45, 80)
    f = file5(b"cut.txt", z.finish(), z.content(), method=3)
    return RAR5_SIG + main5() + file5(b"ok.txt", TEXT) + f[:-60]


@seed("rar5", "oversized", "64m-window-1tib-file")
def _():
    z = Lz5()
    z.lit(TEXT)
    z.match(1, 4000)
    z.filter(1, 0x3FFFFF)
    z.lit(TEXT)
    return (RAR5_SIG + main5() +
            file5(b"huge.bin", z.finish(), z.content(), method=3, dic=9,
                  unp=1 << 40, size=1 << 38))


# --------------------------------------------------------------------------
# xar
# --------------------------------------------------------------------------
XAR_HASH = {1: ("sha1", 20), 2: ("md5", 16)}


class Xar:
    def __init__(self, alg=1):
        self.alg = alg
        self.hash, n = XAR_HASH.get(alg, ("sha1", 0))
        self.heap = bytearray(n)
        self.skip = n
        self.xml = ""
        self.ids = 0

    def digest(self, b):
        return hashlib.new(self.hash, b).hexdigest()

    def data(self, raw, enc="octet-stream", tag="data", attrs="", pre="", size=None,
             length=None, bad=False):
        comp = {
            "octet-stream": lambda b: b,
            "x-gzip": zlib.compress,
            "x-bzip2": bz2.compress,
            "x-lzma": lambda b: lzma.compress(b, format=lzma.FORMAT_ALONE),
            "x-xz": lzma.compress,
        }.get(enc, lambda b: b)(raw)
        off = len(self.heap)
        self.heap += comp
        asum, esum = self.digest(comp), self.digest(raw)
        if bad:
            asum, esum = esum[::-1], asum[::-1]
        return (f"<{tag}{attrs}>{pre}"
                f"<length>{len(comp) if length is None else length}</length>"
                f"<offset>{off}</offset>"
                f"<size>{len(raw) if size is None else size}</size>"
                f'<encoding style="application/{enc}"/>'
                f'<archived-checksum style="{self.hash}">{asum}</archived-checksum>'
                f'<extracted-checksum style="{self.hash}">{esum}</extracted-checksum>'
                f"</{tag}>")

    def file(self, name, body="", typ="<type>file</type>", mode="0644"):
        self.ids += 1
        if not name.startswith("<"):
            name = f"<name>{name}</name>"
        return (f'<file id="{self.ids}">{name}{typ}<mode>{mode}</mode>'
                f"<uid>1000</uid><user>user</user><gid>100</gid><group>users</group>"
                f"<mtime>2024-01-01T12:00:00Z</mtime>{body}</file>")

    def build(self, xml, toc_sum=None, close="</toc></xar>"):
        chk = ""
        if self.skip:
            chk = (f'<checksum style="{self.hash}"><offset>0</offset>'
                   f"<size>{self.skip}</size></checksum>")
        toc = ('<?xml version="1.0" encoding="UTF-8"?>\n<xar><toc>'
               "<creation-time>2024-01-01T12:00:00</creation-time>"
               + chk + xml + close).encode()
        z = zlib.compress(toc, 9)
        if self.skip:
            self.heap[:self.skip] = toc_sum or hashlib.new(self.hash, z).digest()
        return (b"xar!" + pack(">HHQQI", 28, 1, len(z), len(toc), self.alg) +
                z + bytes(self.heap))


DIRTYPE = "<type>directory</type>"


@seed("xar", "valid", "gzip-sha1-nested-dirs")
def _():
    x = Xar()
    inner = x.file("a.txt", x.data(TEXT * 4, "x-gzip"))
    sub = x.file("sub", x.file("b.txt", x.data(b"b" * 300, "x-gzip")), DIRTYPE, "0755")
    return x.build(x.file("dir", inner + sub, DIRTYPE, "0755"))


@seed("xar", "valid", "bzip2-lzma-xz-md5")
def _():
    x = Xar(2)
    return x.build("".join(x.file(n, x.data(TEXT * 5, n)) for n in
                           ("x-bzip2", "x-lzma", "x-xz")))


@seed("xar", "valid", "links-devices-flags-xattr")
def _():
    x = Xar()
    body = x.data(TEXT, "x-gzip")
    body += x.data(b"attribute value", "x-gzip", "ea", ' id="0"',
                   "<name>user.test</name><fstype>ext3</fstype>")
    body += "<ext2><NoDump/><Immutable/><AppendOnly/></ext2>"
    body += "<flags><UserNoDump/><UserImmutable/></flags>"
    xml = x.file("orig", body, '<type link="original">hardlink</type>')
    xml += x.file("hard", "", '<type link="1">hardlink</type>')
    xml += x.file("soft", '<link type="file">orig</link>', "<type>symlink</type>", "0777")
    xml += x.file("null", "<device><major>1</major><minor>3</minor></device>",
                  "<type>character special</type>", "0666")
    xml += x.file("pipe", "", "<type>fifo</type>")
    return x.build(xml)


@seed("xar", "valid", "no-checksum-base64-name")
def _():
    x = Xar(0)
    name = base64.b64encode("n\u00e4me.txt".encode()).decode()
    times = "<ctime>2023-02-28T23:59:59Z</ctime><atime>2024-02-29T00:00:00Z</atime>"
    xml = x.file(f'<name enctype="base64">{name}</name>', times + x.data(TEXT))
    xml += x.file("plain &amp; simple", x.data(b"raw heap data"))
    return x.build(xml)


@seed("xar", "boundary", "zero-length-and-max-integers")
def _():
    x = Xar()
    xml = x.file("zero", x.data(b""), mode="07777")
    xml += x.file("one", x.data(b"1"), mode="0")
    xml += (f'<file id="{(1 << 64) - 1}"><name>m</name><type>file</type>'
            f"<mode>0177777</mode><uid>{(1 << 63) - 1}</uid><gid>{1 << 63}</gid>"
            "<inode>18446744073709551615</inode><deviceno>4294967296</deviceno>"
            "<mtime>1970-01-01T00:00:00Z</mtime></file>")
    return x.build(xml)


@seed("xar", "boundary", "deeply-nested-directories")
def _():
    x = Xar()
    xml = x.file("leaf", x.data(b"deep"))
    for _i in range(128):
        xml = x.file("d", xml, DIRTYPE, "0755")
    return x.build(xml)


@seed("xar", "semantic", "wrong-checksums-and-sizes")
def _():
    x = Xar()
    xml = x.file("sums", x.data(TEXT * 2, "x-gzip", bad=True))
    xml += x.file("size", x.data(TEXT * 2, "x-gzip", size=10))
    xml += x.file("dangling", "", '<type link="99">hardlink</type>')
    return x.build(xml, toc_sum=b"\xAA" * 20)


@seed("xar", "malformed", "misnested-toc-xml")
def _():
    x = Xar()
    xml = x.file("ok", x.data(TEXT, "x-unknown"))
    xml += ('<file id="x"><name enctype="base64">@@@=</name><mode>09z</mode>'
            "<mtime>2024-13-99T99:99</mtime><data><offset>-1</offset>"
            "<length>abc</length></file></data>")
    return x.build(xml, close="</xar></toc>")


@seed("xar", "truncated", "bzip2-heap-cut")
def _():
    x = Xar()
    xml = x.file("first", x.data(TEXT, "x-gzip"))
    xml += x.file("cut", x.data(garbage(500, 8), "x-bzip2"))
    return x.build(xml)[:-300]


@seed("xar", "oversized", "huge-data-length")
def _():
    x = Xar()
    xml = x.file("huge", x.data(TEXT * 3, "x-xz", size=1 << 62, length=1 << 61))
    return x.build(xml)


# --------------------------------------------------------------------------
# ISO 9660.  The libarchive bidder needs 24 sectors (48 KiB) to be present.
# --------------------------------------------------------------------------
SEC = 2048
DATE7 = bytes([124, 1, 1, 12, 0, 0, 0])


def both16(n):
    return pack("<H", n) + pack(">H", n)


def both32(n):
    return pack("<I", n) + pack(">I", n)


def drec(name, lba, size, flags=0, su=b""):
    body = (b"\0" + both32(lba) + both32(size) + DATE7 + bytes([flags, 0, 0]) +
            both16(1) + bytes([len(name)]) + name)
    if len(name) % 2 == 0:
        body += b"\0"
    body += su
    if len(body) % 2 == 0:
        body += b"\0"
    return bytes([len(body) + 1]) + body


def voldesc(typ, root, vol, joliet=False):
    v = bytearray(SEC)

    def text(off, n, s=""):
        raw = s.encode("utf-16-be" if joliet else "ascii")
        fill = b"\0 " * (n // 2) + b"\0" * (n % 2) if joliet else b" " * n
        v[off:off + n] = raw + fill[len(raw):]

    v[0:7] = bytes([typ]) + b"CD001\x01"
    text(8, 32, "LINUX")
    text(40, 32, "SEED")
    v[80:88] = both32(vol)
    if joliet:
        v[88:91] = b"%/E"
    v[120:132] = both16(1) + both16(1) + both16(SEC)
    v[132:140] = both32(10)
    v[140:144] = pack("<I", 19)
    v[148:152] = pack(">I", 20)
    v[156:190] = drec(b"\0", root, SEC, 2)
    for off, n in ((190, 128), (318, 128), (446, 128), (574, 128), (702, 37),
                   (739, 37), (776, 37)):
        text(off, n)
    for off in (813, 830, 847, 864):
        v[off:off + 17] = b"2024010112000000\0"
    v[881] = 1
    return bytes(v)


def iso(secs, total=26, extra_vd=None, vol=None):
    img = bytearray(total * SEC)
    vds = [voldesc(1, 21, vol or total)]
    if extra_vd:
        vds.append(extra_vd)
    vds.append(b"\xffCD001\x01")
    allsecs = {16 + i: d for i, d in enumerate(vds)}
    allsecs[19] = pack("<BBIHBB", 1, 0, 21, 1, 0, 0)
    allsecs[20] = pack(">BBIHBB", 1, 0, 21, 1, 0, 0)
    allsecs.update(secs)
    for lba, d in allsecs.items():
        img[lba * SEC:lba * SEC + len(d)] = d
    return bytes(img[:total * SEC])


def susp(tag, data):
    return tag + bytes([4 + len(data), 1]) + data


SP = susp(b"SP", b"\xbe\xef\0")


def rr(mode, name=None, extra=b"", tf=True):
    out = susp(b"PX", both32(mode) + both32(1) + both32(1000) + both32(100))
    if tf:
        out += susp(b"TF", b"\x0e" + DATE7 * 3)
    if name is not None:
        out += susp(b"NM", b"\0" + name)
    return out + extra


def ce(lba, off, size):
    return susp(b"CE", both32(lba) + both32(off) + both32(size))


def dots(lba, parent=21, rock=False):
    if not rock:
        return drec(b"\0", lba, SEC, 2) + drec(b"\1", parent, SEC, 2)
    sp = SP if lba == 21 else b""
    return (drec(b"\0", lba, SEC, 2, sp + rr(0o40755)) +
            drec(b"\1", parent, SEC, 2, rr(0o40755)))


def zisofs(blocks, total):
    """blocks: list of raw 32 KiB chunks; None stands for an all-zero block."""
    head = b"\x37\xe4\x53\x96\xc9\xdb\xd6\x07" + pack("<IBBH", total, 4, 15, 0)
    pos = 16 + 4 * (len(blocks) + 1)
    ptrs, body = [pos], b""
    for b in blocks:
        body += b"" if b is None else zlib.compress(b, 9)
        ptrs.append(pos + len(body))
    return head + b"".join(pack("<I", p) for p in ptrs) + body


def zf(total):
    return susp(b"ZF", b"pz\x04\x0f" + both32(total))


@seed("iso9660", "valid", "rockridge-symlink-ce-device")
def _():
    sl = susp(b"SL", b"\0" + b"\x04\0" + b"\0\x03sub" + b"\0\x06nested")
    root = dots(21, rock=True)
    root += drec(b"HELLO.TXT;1", 24, len(TEXT), 0, rr(0o100644, b"hello world.txt"))
    root += drec(b"LINK.;1", 0, 0, 0, rr(0o120777, b"link", ce(22, 0, len(sl))))
    root += drec(b"NULL.;1", 0, 0, 0,
                 rr(0o020666, b"null", susp(b"PN", both32(1) + both32(3))))
    root += drec(b"SUB", 23, SEC, 2, rr(0o40755, b"sub"))
    sub = dots(23, rock=True)
    sub += drec(b"NESTED.;1", 25, 12, 0, rr(0o100600, b"nested"))
    return iso({21: root, 22: sl, 23: sub, 24: TEXT, 25: b"nested data\n"})


@seed("iso9660", "valid", "joliet-unicode-names")
def _():
    root = dots(21) + drec(b"FILE.TXT;1", 24, len(TEXT))
    root += drec(b"SUB", 23, SEC, 2)
    jroot = dots(22, 22)
    jroot += drec("\u00fcn\u00efcode \u65e5\u672c.txt;1".encode("utf-16-be"), 24, len(TEXT))
    jroot += drec("Long Directory Name".encode("utf-16-be"), 23, SEC, 2)
    sub = dots(23, 22) + drec("in.txt".encode("utf-16-be"), 25, 5)
    return iso({21: root, 22: jroot, 23: sub, 24: TEXT, 25: b"12345"},
               extra_vd=voldesc(2, 22, 26, joliet=True))


@seed("iso9660", "valid", "zisofs-two-blocks")
def _():
    raw = (TEXT * 800)[:34000]
    z = zisofs([raw[:32768], raw[32768:]], len(raw))
    root = dots(21, rock=True)
    root += drec(b"Z.TXT;1", 24, len(z), 0, rr(0o100644, b"z.txt", zf(len(raw))))
    return iso({21: root, 24: z})


@seed("iso9660", "valid", "multi-extent-el-torito")
def _():
    boot = bytearray(SEC)
    boot[0:7] = b"\0CD001\x01"
    boot[7:30] = b"EL TORITO SPECIFICATION"
    boot[71:75] = pack("<I", 23)
    cat = bytearray(64)
    cat[0] = 1
    cat[30:32] = b"\x55\xaa"
    total = sum(int.from_bytes(cat[i:i + 2], "little") for i in range(0, 32, 2))
    cat[28:30] = pack("<H", -total & 0xFFFF)
    cat[32:44] = b"\x88\0\0\0\0\0\x01\0" + pack("<I", 26)
    root = dots(21)
    root += drec(b"BOOT.CAT;1", 23, SEC)
    root += drec(b"MULTI.BIN;1", 24, SEC, 0x80) + drec(b"MULTI.BIN;1", 25, 100)
    root += drec(b"SUB", 22, SEC, 2)
    sub = dots(22) + drec(b"BOOT.IMG;1", 26, 512)
    return iso({21: root, 22: sub, 23: bytes(cat), 24: b"M" * SEC, 25: b"N" * 100,
                26: b"\xeb\xfe" + bytes(508) + b"\x55\xaa"}, 27, bytes(boot))


@seed("iso9660", "boundary", "name-255-through-continuation")
def _():
    rest = susp(b"NM", b"\0" + b"b" * 105)
    su = rr(0o100644, None, susp(b"NM", b"\x01" + b"a" * 125), tf=False)
    su += ce(22, SEC - len(rest), len(rest))
    root = dots(21, rock=True)
    root += drec(b"A.;1", 24, 1, 0, su)
    root += drec(b"E.;1", 24, 0, 0, rr(0o100644, b"e" * 25))
    more = susp(b"NM", b"\0" + b"c" * 130)
    su = rr(0o100644, None, susp(b"NM", b"\x01" + b"d" * 125), tf=False)
    root += drec(b"F.;1", 25, SEC, 0, su + ce(22, 0, len(more)))
    ce_sector = more + bytes(SEC - len(more) - len(rest)) + rest
    return iso({21: root, 22: ce_sector, 24: b"1", 25: b"f" * SEC})


@seed("iso9660", "boundary", "zisofs-exact-blocks-zero-block")
def _():
    z = zisofs([b"\x5a" * 32768, None], 65536)
    root = dots(21, rock=True)
    root += drec(b"Z.;1", 24, len(z), 0, rr(0o100644, b"exact", zf(65536)))
    z0 = zisofs([], 0)
    root += drec(b"ZERO.;1", 25, len(z0), 0, rr(0o100644, b"zero", zf(0)))
    return iso({21: root, 24: z, 25: z0})


@seed("iso9660", "semantic", "relocated-dir-without-parent-link")
def _():
    # CL points at a directory without RE/PL; another CL points at the root.
    root = dots(21, rock=True)
    root += drec(b"MOVED.;1", 24, 0, 0,
                 rr(0o100644, b"moved", susp(b"CL", both32(23))))
    root += drec(b"LOOP.;1", 24, 0, 0,
                 rr(0o100644, b"loop", susp(b"CL", both32(21))))
    root += drec(b"RR_MOVED", 22, SEC, 2, rr(0o40755, b"rr_moved", susp(b"RE", b"")))
    moved = dots(22, rock=True)
    moved += drec(b"DEEP", 23, SEC, 2,
                  rr(0o40755, b"deep", susp(b"RE", b"")))
    deep = (drec(b"\0", 23, SEC, 2, rr(0o40755)) +
            drec(b"\1", 22, SEC, 2, rr(0o40755, None, susp(b"PL", both32(22)))))
    deep += drec(b"F.;1", 25, 4, 0, rr(0o40755, b"mode-says-dir"))
    return iso({21: root, 22: moved, 23: deep, 25: b"data"})


@seed("iso9660", "malformed", "bad-susp-and-record-lengths")
def _():
    root = dots(21, rock=True)
    root += drec(b"PX.;1", 24, 4, 0, b"PX\x08\x01\0\0\0\0" + susp(b"NM", b"\0px"))
    root += drec(b"SL.;1", 24, 0, 0,
                 rr(0o120777, b"sl", susp(b"SL", b"\0\0\xf0abc"), tf=False))
    root += drec(b"NM.;1", 25, 4, 0, b"NM\x03\x01\0\0" + b"TF\xff\x01\x7f")
    bad = bytearray(drec(b"SHORT.;1", 25, 4))
    bad[0] = 20
    return iso({21: root + bytes(bad), 24: b"data", 25: b"more"})


@seed("iso9660", "truncated", "file-data-cut")
def _():
    root = dots(21, rock=True)
    root += drec(b"BIG.;1", 24, 4 * SEC, 0, rr(0o100644, b"big"))
    img = iso({21: root, 24: (TEXT * 200)[:4 * SEC]}, 28)
    return img[:24 * SEC + 1500]


@seed("iso9660", "oversized", "4gib-file-and-huge-volume")
def _():
    z = zisofs([TEXT], len(TEXT))
    root = dots(21, rock=True)
    root += drec(b"Z.;1", 24, len(z), 0, rr(0o100644, b"zhuge", zf(0xFFFFFFFF)))
    root += drec(b"HUGE.;1", 25, 0xFFFFFFFF, 0, rr(0o100644, b"huge"))
    return iso({21: root, 24: z, 25: TEXT}, vol=0xFFFFFFF0)


# --------------------------------------------------------------------------
def main():
    if len(sys.argv) != 2:
        print("usage: generate.py OUTPUT_DIRECTORY", file=sys.stderr)
        return 2
    written = 0
    for name, fn in SEEDS:
        try:
            data = fn()
            if len(data) >= 65536:
                raise ValueError(f"seed too large: {len(data)} bytes")
            with open(os.path.join(sys.argv[1], name), "wb") as f:
                f.write(data)
            written += 1
        except Exception as e:
            print(f"{name}: {type(e).__name__}: {e}", file=sys.stderr)
    print(f"{written} of {len(SEEDS)} seeds written")
    return 0 if written else 1


if __name__ == "__main__":
    sys.exit(main())
```