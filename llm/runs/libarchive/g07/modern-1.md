```python
#!/usr/bin/env python3
"""Generate deterministic seed files for fuzzing libarchive's readers."""
import bz2
import hashlib
import hmac
import lzma
import os
import struct
import sys
import zlib

pack = struct.pack
SEEDS = []


def seed(name):
    def wrap(fn):
        SEEDS.append((name, fn))
        return fn
    return wrap


def crc32(data):
    return zlib.crc32(data) & 0xFFFFFFFF


TEXT = b"The quick brown fox jumps over the lazy dog. " * 6
HELLO = b"hello, archive\n"
EPOCH = 1700000000
DOSTIME = ((2023 - 1980) << 25) | (11 << 21) | (14 << 16) | (22 << 11) | (13 << 5) | 10


def noise(n, state=0x1234567):
    out = bytearray()
    for _ in range(n):
        state = (state * 1103515245 + 12345) & 0x7FFFFFFF
        out.append((state >> 16) & 0xFF)
    return bytes(out)


def x86_code(n):
    out = bytearray()
    for k in range(n):
        out += b"\x55\x8b\xec\xe8" + pack("<I", 0x100 + k * 16)
        out += b"\x83\xc4\x08\xe9" + pack("<I", 0x40 + k * 4) + b"\x5d\xc3"
    return bytes(out)


# --------------------------------------------------------------------------
# CRC helpers
# --------------------------------------------------------------------------
def _crc_table():
    table = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ (0xEDB88320 if c & 1 else 0)
        table.append(c)
    return table


CRCTAB = _crc_table()
CRCREV = {v >> 24: i for i, v in enumerate(CRCTAB)}


def crc_patch(prefix, target):
    """Four bytes that make crc32(prefix + patch) equal to target."""
    state = crc32(prefix) ^ 0xFFFFFFFF
    c = target ^ 0xFFFFFFFF
    for _ in range(4):
        i = CRCREV[c >> 24]
        c = (((c ^ CRCTAB[i]) << 8) | i) & 0xFFFFFFFF
    return pack("<I", c ^ state)


# --------------------------------------------------------------------------
# AES (encryption only) for WinZip AES
# --------------------------------------------------------------------------
def _xt(a):
    return ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 0xFF


def _sbox():
    box = [0] * 256
    p = q = 1
    while True:
        p = p ^ _xt(p)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q
        for r in range(1, 5):
            x ^= ((q << r) | (q >> (8 - r))) & 0xFF
        box[p] = x ^ 0x63
        if p == 1:
            break
    box[0] = 0x63
    return box


SBOX = _sbox()


def aes_encrypt(key, block):
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = [SBOX[x] for x in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xt(rcon)
        elif nk > 6 and i % nk == 4:
            t = [SBOX[x] for x in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    s = [a ^ b for a, b in zip(block, sum(w[:4], []))]
    for r in range(1, nr + 1):
        s = [SBOX[x] for x in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]
        if r != nr:
            m = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                t = a[0] ^ a[1] ^ a[2] ^ a[3]
                m += [a[i] ^ t ^ _xt(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
            s = m
        s = [a ^ b for a, b in zip(s, sum(w[4 * r:4 * r + 4], []))]
    return bytes(s)


# --------------------------------------------------------------------------
# ZIP
# --------------------------------------------------------------------------
def zx(tag, data):
    return pack("<HH", tag, len(data)) + data


def deflate(data):
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


def zip_archive(entries, comment=b"", count=None, zip64_end=False):
    out, cd = bytearray(), bytearray()
    for e in entries:
        name = e["name"]
        data = e.get("data", b"")
        body = e.get("body", data)
        method = e.get("method", 0)
        flags = e.get("flags", 0)
        crc = e.get("crc", crc32(data))
        usize = e.get("usize", len(data))
        csize = e.get("csize", len(body))
        ver = e.get("ver", 20)
        lx = e.get("lextra", e.get("extra", b""))
        cx = e.get("cextra", e.get("extra", b""))
        off = len(out)
        stream, z64 = e.get("stream"), e.get("z64")
        lcrc, lc, lu = crc, e.get("lcsize", csize), e.get("lusize", usize)
        if stream:
            flags |= 8
            lcrc = lc = lu = 0
        cc, cu, coff = csize, usize, off
        if z64:
            ver = 45
            lx = zx(1, pack("<QQ", lu, lc)) + lx
            cx = zx(1, pack("<QQQ", usize, csize, off)) + cx
            lc = lu = cc = cu = coff = 0xFFFFFFFF
        lname = e.get("lname", name)
        out += pack("<IHHHIIIIHH", 0x04034B50, ver, flags, method, DOSTIME,
                    lcrc, lc, lu, len(lname), len(lx)) + lname + lx + body
        if stream:
            out += pack("<IIQQ" if z64 else "<IIII", 0x08074B50, crc, csize, usize)
        cd += pack("<IHHHHIIIIHHHHHII", 0x02014B50, (3 << 8) | 63, ver, flags,
                   method, DOSTIME, crc, cc, cu, len(name), len(cx), 0, 0, 0,
                   (e.get("mode", 0o100644) << 16) & 0xFFFFFFFF, coff) + name + cx
    cdoff = len(out)
    n = len(entries) if count is None else count
    out += cd
    if zip64_end:
        pos = len(out)
        out += pack("<IQHHIIQQQQ", 0x06064B50, 44, 45, 45, 0, 0, n, n, len(cd), cdoff)
        out += pack("<IIQI", 0x07064B50, 0, pos, 1)
        out += pack("<IHHHHIIH", 0x06054B50, 0, 0, 0xFFFF, 0xFFFF,
                    0xFFFFFFFF, 0xFFFFFFFF, len(comment))
    else:
        out += pack("<IHHHHIIH", 0x06054B50, 0, 0, n, n, len(cd), cdoff, len(comment))
    return bytes(out + comment)


def zip_lzma(data, dict_size=None):
    alone = lzma.compress(data, format=lzma.FORMAT_ALONE, preset=1)
    props = alone[:5]
    if dict_size is not None:
        props = alone[:1] + pack("<I", dict_size)
    return b"\x09\x14\x05\x00" + props + alone[13:]


def zipcrypto(data, password, check):
    keys = [0x12345678, 0x23456789, 0x34567890]

    def update(b):
        keys[0] = CRCTAB[(keys[0] ^ b) & 0xFF] ^ (keys[0] >> 8)
        keys[1] = ((keys[1] + (keys[0] & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        keys[2] = CRCTAB[(keys[2] ^ (keys[1] >> 24)) & 0xFF] ^ (keys[2] >> 8)

    for b in password:
        update(b)
    out = bytearray()
    for b in noise(11) + bytes([check]) + data:
        t = (keys[2] | 2) & 0xFFFF
        out.append(b ^ (((t * (t ^ 1)) >> 8) & 0xFF))
        update(b)
    return bytes(out)


def winzip_aes(data, password, strength):
    klen = {1: 16, 2: 24, 3: 32}[strength]
    salt = noise(klen // 2, 99)
    dk = hashlib.pbkdf2_hmac("sha1", password, salt, 1000, 2 * klen + 2)
    out = bytearray()
    for i in range(0, len(data), 16):
        ks = aes_encrypt(dk[:klen], (i // 16 + 1).to_bytes(16, "little"))
        out += bytes(a ^ b for a, b in zip(data[i:i + 16], ks))
    mac = hmac.new(dk[klen:2 * klen], bytes(out), hashlib.sha1).digest()[:10]
    return salt + dk[2 * klen:] + bytes(out) + mac


@seed("zip.valid__lzma-bzip2-xz-methods")
def _():
    return zip_archive([
        dict(name=b"a.lzma", data=TEXT, body=zip_lzma(TEXT), method=14, flags=2, ver=63),
        dict(name=b"b.bz2", data=TEXT, body=bz2.compress(TEXT), method=12, ver=46),
        dict(name=b"c.xz", data=TEXT, body=lzma.compress(TEXT), method=95, ver=63),
    ])


@seed("zip.valid__zip64-data-descriptor")
def _():
    return zip_archive([
        dict(name=b"stream64.txt", data=TEXT, body=deflate(TEXT), method=8,
             stream=True, z64=True),
        dict(name=b"stream32.txt", data=HELLO, body=deflate(HELLO), method=8, stream=True),
    ], zip64_end=True)


@seed("zip.valid__winzip-aes-128-256")
def _():
    comp = deflate(TEXT)
    return zip_archive([
        dict(name=b"aes256", data=TEXT, body=winzip_aes(comp, b"secret", 3),
             method=99, flags=1, crc=0, ver=51,
             extra=zx(0x9901, pack("<H2sBH", 2, b"AE", 3, 8))),
        dict(name=b"aes128", data=HELLO, body=winzip_aes(HELLO, b"secret", 1),
             method=99, flags=1, ver=51,
             extra=zx(0x9901, pack("<H2sBH", 1, b"AE", 1, 0))),
    ])


@seed("zip.valid__zipcrypto-unix-extras-symlink")
def _():
    comp = deflate(TEXT)
    uni = "\u043f\u0440\u0438.txt".encode()
    ut = zx(0x5455, b"\x07" + pack("<III", EPOCH, EPOCH + 1, EPOCH + 2))
    utc = zx(0x5455, b"\x07" + pack("<I", EPOCH))
    ux = zx(0x7875, b"\x01\x04" + pack("<I", 1000) + b"\x04" + pack("<I", 1000))
    up = zx(0x7075, b"\x01" + pack("<I", crc32(b"plain.txt")) + uni)
    return zip_archive([
        dict(name=b"dir/", mode=0o040755, lextra=ut + ux, cextra=utc + ux),
        dict(name=b"enc.txt", data=TEXT, method=8, flags=1,
             body=zipcrypto(comp, b"secret", crc32(TEXT) >> 24)),
        dict(name=b"dir/link", data=b"../enc.txt", mode=0o120777, extra=ux),
        dict(name=b"plain.txt", data=HELLO, extra=up),
    ])


@seed("zip.boundary__eocd-at-search-window-edge")
def _():
    # The end record is searched for in the last 16 KiB of the file.
    return zip_archive([dict(name=b"a", data=b"x"), dict(name=b"b", data=b"")],
                       comment=b"c" * (16384 - 22 - 1))


@seed("zip.boundary__empty-name-zero-and-one-byte")
def _():
    return zip_archive([
        dict(name=b"", data=b""),
        dict(name=b"z", data=b"", body=deflate(b""), method=8),
        dict(name=b"o", data=b"1", z64=True),
        dict(name=b"n" * 1024, data=b"1", extra=zx(0x5455, b"\x00") + zx(0xCAFE, b"")),
    ])


@seed("zip.semantic__local-central-mismatch")
def _():
    return zip_archive([
        dict(name=b"central.txt", lname=b"local-name.txt", data=TEXT,
             body=deflate(TEXT), method=8, crc=0xDEADBEEF,
             usize=len(TEXT) - 7, lusize=len(TEXT) + 9),
        dict(name=b"stored", data=HELLO, usize=4, lcsize=3),
    ])


@seed("zip.malformed__extra-field-overrun")
def _():
    return zip_archive([
        dict(name=b"ok", data=HELLO),
        dict(name=b"bad-ut", data=HELLO, extra=pack("<HH", 0x5455, 200) + b"\x07\0\0\0\0"),
        dict(name=b"bad-aes", data=HELLO, method=99, flags=1,
             extra=zx(0x9901, b"\x09\x00XX\x07")),
    ])


@seed("zip.truncated__inside-bzip2-data-streaming")
def _():
    body = bz2.compress(TEXT)
    full = zip_archive([
        dict(name=b"first", data=TEXT, body=deflate(TEXT), method=8, stream=True),
        dict(name=b"second", data=TEXT, body=body, method=12, ver=46),
    ])
    return full[:full.index(body) + len(body) // 2]


@seed("zip.oversized__zip64-sizes-and-entry-count")
def _():
    return zip_archive([
        dict(name=b"huge-lzma", data=TEXT, body=zip_lzma(TEXT, 1 << 28), method=14,
             flags=2, usize=1 << 62, z64=True),
        dict(name=b"huge-stored", data=HELLO, usize=1 << 40, csize=1 << 40, z64=True),
    ], count=0xFFFE)


# --------------------------------------------------------------------------
# 7-Zip
# --------------------------------------------------------------------------
M_COPY, M_DELTA, M_LZMA2 = b"\x00", b"\x03", b"\x21"
M_LZMA, M_BCJ, M_BCJ2 = b"\x03\x01\x01", b"\x03\x03\x01\x03", b"\x03\x03\x01\x1b"
M_DEFLATE, M_BZIP2 = b"\x04\x01\x08", b"\x04\x02\x02"
LZ1 = {"id": lzma.FILTER_LZMA1, "dict_size": 65536, "lc": 3, "lp": 0, "pb": 2}
LZ2 = {"id": lzma.FILTER_LZMA2, "dict_size": 65536}
LZ1_PROPS = b"\x5d" + pack("<I", 65536)
LZ2_PROPS = b"\x08"


def raw_lzma(data, *filters):
    return lzma.compress(data, format=lzma.FORMAT_RAW, filters=list(filters))


def num7(n):
    for i in range(8):
        if n < 1 << (7 * (i + 1)):
            first = ((0xFF00 >> i) & 0xFF) | (n >> (8 * i))
            return bytes([first]) + (n & ((1 << (8 * i)) - 1)).to_bytes(i, "little")
    return b"\xff" + n.to_bytes(8, "little")


def coder7(method, props=b"", nin=1, nout=1):
    cplx = nin != 1 or nout != 1
    out = bytes([len(method) | (0x10 if cplx else 0) | (0x20 if props else 0)]) + method
    if cplx:
        out += num7(nin) + num7(nout)
    if props:
        out += num7(len(props)) + props
    return out


def folder7(coders, binds=(), packs=()):
    out = num7(len(coders)) + b"".join(coders)
    for i, o in binds:
        out += num7(i) + num7(o)
    return out + b"".join(num7(p) for p in packs)


def streams7(packpos, packsizes, folders, subs=b""):
    """folders: list of (folder bytes, unpack sizes, crc or None)."""
    pos = packpos if isinstance(packpos, bytes) else num7(packpos)
    out = b"\x06" + pos + num7(len(packsizes)) + b"\x09"
    out += b"".join(num7(s) for s in packsizes) + b"\x00"
    out += b"\x07\x0b" + num7(len(folders)) + b"\x00"
    out += b"".join(f[0] for f in folders) + b"\x0c"
    out += b"".join(num7(s) for f in folders for s in f[1])
    crcs = [f[2] for f in folders]
    if all(c is not None for c in crcs):
        out += b"\x0a\x01" + b"".join(pack("<I", c) for c in crcs)
    out += b"\x00"
    if subs:
        out += b"\x08" + subs + b"\x00"
    return out + b"\x00"


def subs7(groups):
    out = b"\x0d" + b"".join(num7(len(g)) for g in groups)
    out += b"\x09" + b"".join(num7(len(d)) for g in groups for d in g[:-1])
    out += b"\x0a\x01" + b"".join(pack("<I", crc32(d)) for g in groups for d in g)
    return out


def bitvec(flags):
    out = bytearray((len(flags) + 7) // 8)
    for i, f in enumerate(flags):
        if f:
            out[i // 8] |= 0x80 >> (i % 8)
    return bytes(out)


def prop7(kind, data):
    return bytes([kind]) + num7(len(data)) + data


def files7(names, empty=None, emptyfile=None, anti=None, attrs=None, times=False, dummy=0):
    out = num7(len(names))
    if empty:
        out += prop7(0x0E, bitvec(empty))
        if emptyfile:
            out += prop7(0x0F, bitvec(emptyfile))
        if anti:
            out += prop7(0x10, bitvec(anti))
    if dummy:
        out += prop7(0x19, bytes(dummy))
    out += prop7(0x11, b"\x00" + b"".join(n.encode("utf-16-le") + b"\0\0" for n in names))
    if times:
        base = (EPOCH + 11644473600) * 10000000
        for kind in (0x12, 0x13, 0x14):
            out += prop7(kind, b"\x01\x00" + b"".join(
                pack("<Q", base + kind * 1000 + i) for i in range(len(names))))
    if attrs:
        out += prop7(0x15, b"\x01\x00" + b"".join(pack("<I", a) for a in attrs))
    return out + b"\x00"


def unix_attr(mode, dos=0x20):
    return ((mode << 16) | 0x8000 | dos) & 0xFFFFFFFF


def header7(streams, files):
    return b"\x01" + (b"\x04" + streams if streams else b"") + b"\x05" + files + b"\x00"


def seven(packed, header, encode=False):
    if encode:
        comp = raw_lzma(header, LZ1)
        enc = b"\x17" + streams7(len(packed), [len(comp)], [
            (folder7([coder7(M_LZMA, LZ1_PROPS)]), [len(header)], crc32(header))])
        packed, header = packed + comp, enc
    start = pack("<QQI", len(packed), len(header), crc32(header))
    return b"7z\xbc\xaf\x27\x1c\x00\x04" + pack("<I", crc32(start)) + start + packed + header


def bcj2(data):
    """Split x86 code into the four BCJ2 streams."""
    main, call, jump, rc = bytearray(), bytearray(), bytearray(), bytearray()
    probs = [1024] * 258
    low, rng, cache, csize = 0, 0xFFFFFFFF, 0, 1

    def shift():
        nonlocal low, cache, csize
        if low < 0xFF000000 or low > 0xFFFFFFFF:
            carry = low >> 32
            while csize:
                rc.append((cache + carry) & 0xFF)
                cache = 0xFF
                csize -= 1
            cache = (low >> 24) & 0xFF
        csize += 1
        low = (low & 0x00FFFFFF) << 8

    i = prev = 0
    while i < len(data):
        b = data[i]
        main.append(b)
        i += 1
        if not (b & 0xFE == 0xE8 or (prev == 0x0F and b & 0xF0 == 0x80)):
            prev = b
            continue
        if i == len(data):
            break
        idx = prev if b == 0xE8 else 256 if b == 0xE9 else 257
        bound = (rng >> 11) * probs[idx]
        if i + 4 <= len(data):
            low += bound
            rng -= bound
            probs[idx] -= probs[idx] >> 5
            v = struct.unpack("<I", data[i:i + 4])[0]
            i += 4
            (call if b == 0xE8 else jump).extend(pack(">I", (v + i) & 0xFFFFFFFF))
            prev = v >> 24
        else:
            rng = bound
            probs[idx] += (2048 - probs[idx]) >> 5
            prev = b
        while rng < 1 << 24:
            rng = (rng << 8) & 0xFFFFFFFF
            shift()
    for _ in range(5):
        shift()
    return bytes(main), bytes(call), bytes(jump), bytes(rc)


@seed("7zip.valid__lzma2-solid-empty-file-dir-times")
def _():
    a, b = TEXT, HELLO
    comp = raw_lzma(a + b, LZ2)
    st = streams7(0, [len(comp)],
                  [(folder7([coder7(M_LZMA2, LZ2_PROPS)]), [len(a + b)], None)],
                  subs7([[a, b]]))
    fi = files7(["dir", "dir/a.txt", "b-\u00e9.txt", "empty"],
                empty=[1, 0, 0, 1], emptyfile=[0, 1], times=True, dummy=3,
                attrs=[unix_attr(0o040755, 0x10), unix_attr(0o100644),
                       unix_attr(0o100600), unix_attr(0o100644)])
    return seven(comp, header7(st, fi))


@seed("7zip.valid__encoded-header-bzip2-deflate-folders")
def _():
    p1, p2 = bz2.compress(TEXT), deflate(HELLO * 5)
    st = streams7(0, [len(p1), len(p2)], [
        (folder7([coder7(M_BZIP2)]), [len(TEXT)], crc32(TEXT)),
        (folder7([coder7(M_DEFLATE)]), [len(HELLO) * 5], crc32(HELLO * 5))])
    return seven(p1 + p2, header7(st, files7(["one.txt", "two.txt"])), encode=True)


@seed("7zip.valid__bcj-x86-lzma1")
def _():
    code = x86_code(24)
    comp = raw_lzma(code, {"id": lzma.FILTER_X86}, LZ1)
    fo = folder7([coder7(M_LZMA, LZ1_PROPS), coder7(M_BCJ)], [(1, 0)])
    st = streams7(0, [len(comp)], [(fo, [len(code)] * 2, crc32(code))])
    return seven(comp, header7(st, files7(["prog.exe"], attrs=[0x20])))


@seed("7zip.valid__bcj2-four-streams")
def _():
    code = x86_code(30)
    main, call, jump, rc = bcj2(code)
    cm, cc, cj = (raw_lzma(x, LZ1) for x in (main, call, jump))
    lz = coder7(M_LZMA, LZ1_PROPS)
    fo = folder7([lz, lz, lz, coder7(M_BCJ2, nin=4)],
                 [(5, 0), (4, 1), (3, 2)], [2, 6, 1, 0])
    packs = [cm, rc, cc, cj]
    st = streams7(0, [len(p) for p in packs],
                  [(fo, [len(jump), len(call), len(main), len(code)], crc32(code))])
    return seven(b"".join(packs), header7(st, files7(["prog.dll"])))


@seed("7zip.boundary__nine-empty-entries-anti-items")
def _():
    names = ["e%d" % i for i in range(9)]
    fi = files7(names, empty=[1] * 9, emptyfile=[1] * 8 + [0], anti=[0] * 7 + [1, 0])
    return seven(b"", header7(b"", fi))


@seed("7zip.boundary__delta-256-zero-substreams-wide-number")
def _():
    data = noise(16) * 20
    comp = raw_lzma(data, {"id": lzma.FILTER_DELTA, "dist": 256}, LZ2)
    parts = [b"", data[:1], data[1:]]
    delta = folder7([coder7(M_LZMA2, LZ2_PROPS), coder7(M_DELTA, b"\xff")], [(1, 0)])
    copy = folder7([coder7(M_COPY)])
    st = streams7(b"\xff" + bytes(8), [len(comp), 1],
                  [(delta, [len(data)] * 2, None), (copy, [1], None)],
                  subs7([parts, [b"Z"]]))
    return seven(comp + b"Z", header7(st, files7(["zero", "one", "rest", "copy"])))


@seed("7zip.semantic__wrong-crc-and-unpack-size")
def _():
    comp = deflate(TEXT)
    st = streams7(0, [len(comp)],
                  [(folder7([coder7(M_DEFLATE)]), [len(TEXT) + 100], 0x0BADF00D)])
    fi = files7(["short.txt"], attrs=[unix_attr(0o040755, 0x10)])
    return seven(comp, header7(st, fi))


@seed("7zip.malformed__bind-pair-out-of-range")
def _():
    code = x86_code(4)
    comp = raw_lzma(code, LZ1)
    fo = folder7([coder7(M_LZMA, LZ1_PROPS), coder7(M_BCJ)], [(7, 1)])
    st = streams7(0, [len(comp)], [(fo, [len(code)] * 2, crc32(code))])
    return seven(comp, header7(st, files7(["bad"])))


@seed("7zip.truncated__inside-plain-header")
def _():
    comp = raw_lzma(TEXT, LZ2)
    st = streams7(0, [len(comp)],
                  [(folder7([coder7(M_LZMA2, LZ2_PROPS)]), [len(TEXT)], crc32(TEXT))])
    return seven(comp, header7(st, files7(["cut.txt"], times=True)))[:-40]


@seed("7zip.oversized__unpack-size-and-dictionary")
def _():
    comp = raw_lzma(TEXT, LZ1)
    fo = folder7([coder7(M_LZMA, b"\x5d" + pack("<I", 1 << 28))])
    st = streams7(0, [len(comp)], [(fo, [1 << 40], None)])
    return seven(comp, header7(st, files7(["huge.bin"])))


# --------------------------------------------------------------------------
# Huffman/LZ encoder shared by RAR 3 and RAR 5
# --------------------------------------------------------------------------
class Bits:
    def __init__(self):
        self.v = self.n = 0

    def put(self, val, n):
        self.v = (self.v << n) | (val & ((1 << n) - 1))
        self.n += n

    def align(self):
        self.put(0, -self.n % 8)

    def done(self):
        pad = -self.n % 8
        return (self.v << pad).to_bytes((self.n + pad) // 8, "big")


def flat_lengths(symbols, size):
    """Lengths of a complete, nearly balanced prefix code."""
    syms = set(symbols)
    out = [0] * size
    if not syms:
        return out
    if len(syms) == 1:
        syms.add((min(syms) + 1) % size)
    n = len(syms)
    k = (n - 1).bit_length()
    short = (1 << k) - n
    for i, s in enumerate(sorted(syms)):
        out[s] = k - 1 if i < short else k
    return out


def canon(lengths):
    codes, code = {}, 0
    for ln in range(1, 16):
        for s, sl in enumerate(lengths):
            if sl == ln:
                codes[s] = (code, ln)
                code += 1
        code <<= 1
    return codes


def put_tables(bits, lengths, old=None):
    old = old or [0] * len(lengths)
    toks, i = [], 0
    while i < len(lengths):
        run = 1
        while i + run < len(lengths) and lengths[i + run] == lengths[i]:
            run += 1
        if lengths[i] == 0 and run >= 11:
            run = min(run, 138)
            toks.append((19, run - 11, 7))
        elif lengths[i] == 0 and run >= 3:
            toks.append((18, run - 3, 3))
        else:
            toks.append(((lengths[i] - old[i]) & 15, 0, 0))
            rest = min(run - 1, 10)
            if lengths[i] and rest >= 3:
                toks.append((16, rest - 3, 3))
                run = rest + 1
            else:
                run = 1
        i += run
    pre = flat_lengths([t[0] for t in toks], 20)
    for ln in pre:
        bits.put(ln, 4)
    codes = canon(pre)
    for sym, val, n in toks:
        bits.put(*codes[sym])
        bits.put(val, n)


SIZES = {False: (299, 60, 17, 28), True: (306, 64, 16, 44)}
R3_LBASE = [0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56,
            64, 80, 96, 112, 128, 160, 192, 224]
R3_LBITS = [0] * 8 + [1] * 4 + [2] * 4 + [3] * 4 + [4] * 4 + [5] * 4
R3_SBASE = [0, 4, 8, 16, 32, 64, 128, 192]
R3_SBITS = [2, 2, 3, 4, 5, 6, 6, 6]


class Lz:
    """Collects tokens (table, symbol, 0) or (-1, value, bits) and the output."""

    def __init__(self, five, history=b""):
        self.five = five
        self.out = bytearray(history)
        self.start = len(history)
        self.t = []
        self.h = [0] * 4
        self.last = 0

    def data(self):
        return bytes(self.out[self.start:])

    def take(self):
        t, self.t = self.t, []
        return t

    def raw(self, v, n):
        if n:
            self.t.append((-1, v, n))

    def lit(self, data):
        self.out += data
        self.t += [(0, b, 0) for b in data]

    def _copy(self, n, d):
        if not 0 < d <= len(self.out):
            raise ValueError("distance outside of the window")
        for _ in range(n):
            self.out.append(self.out[-d])
        self.last = n

    def _len(self, table, base, val):
        if self.five:
            if val < 8:
                slot, nbits = val, 0
            else:
                nbits = val.bit_length() - 3
                slot = 4 * (nbits + 1) + ((val >> nbits) & 3)
            extra = val & ((1 << nbits) - 1)
        else:
            slot = max(i for i, b in enumerate(R3_LBASE) if b <= val)
            nbits, extra = R3_LBITS[slot], val - R3_LBASE[slot]
        self.t.append((table, base + slot, 0))
        self.raw(extra, nbits)

    def match(self, n, d):
        if self.five:
            val = n - 2 - (d > 0x100) - (d > 0x2000) - (d > 0x40000)
            self._len(0, 262, val)
        else:
            val = n - 3 - (d >= 0x2000) - (d >= 0x40000)
            self._len(0, 271, val)
        x = d - 1
        if x < 4:
            self.t.append((1, x, 0))
        else:
            b = x.bit_length() - 1
            nbits = b - 1
            self.t.append((1, 2 * b + ((x >> nbits) & 1), 0))
            low = x & ((1 << nbits) - 1)
            if nbits < 4:
                self.raw(low, nbits)
            else:
                self.raw(low >> 4, nbits - 4)
                self.t.append((2, low & 15, 0))
        self.h = [d] + self.h[:3]
        self._copy(n, d)

    def old(self, i, n):
        self.t.append((0, (258 if self.five else 259) + i, 0))
        self._len(3, 0, n - 2)
        d = self.h.pop(i)
        self.h.insert(0, d)
        self._copy(n, d)

    def rep(self):
        self.t.append((0, 257 if self.five else 258, 0))
        self._copy(self.last, self.h[0])

    def short(self, d):
        i = max(k for k, b in enumerate(R3_SBASE) if b <= d - 1)
        self.t.append((0, 263 + i, 0))
        self.raw(d - 1 - R3_SBASE[i], R3_SBITS[i])
        self.h = [d] + self.h[:3]
        self._copy(2, d)


def table_lengths(tokens, five):
    return [flat_lengths([s for k, s, _ in tokens if k == t], size)
            for t, size in enumerate(SIZES[five])]


def emit(bits, tokens, lens):
    codes = [canon(x) for x in lens]
    for k, v, n in tokens:
        if k < 0:
            bits.put(v, n)
        else:
            bits.put(*codes[k][v])


def delta_encode(data, channels):
    out = bytearray()
    for c in range(channels):
        prev = 0
        for b in data[c::channels]:
            out.append((prev - b) & 0xFF)
            prev = b
    return bytes(out)


def e8_encode(data, base):
    buf, i = bytearray(data), 0
    while i <= len(buf) - 5:
        if buf[i] in (0xE8, 0xE9):
            rel = struct.unpack_from("<I", buf, i + 1)[0]
            struct.pack_into("<I", buf, i + 1, rel + base + i + 1)
            i += 5
        else:
            i += 1
    return bytes(buf)


# --------------------------------------------------------------------------
# RAR 1.5 - 4
# --------------------------------------------------------------------------
R3_SIG = b"Rar!\x1a\x07\x00"


def r3_block(kind, flags, body):
    h = pack("<BHH", kind, flags, 7 + len(body)) + body
    return pack("<H", crc32(h) & 0xFFFF) + h


def r3_main(flags=0):
    return R3_SIG + r3_block(0x73, flags, bytes(6))


R3_END = r3_block(0x7B, 0x4000, b"")


def r3_file(name, packed, data=None, method=0x30, flags=0, mode=0o100644, host=3,
            tail=b"", usize=None, psize=None, crc=None, high=None):
    data = packed if data is None else data
    usize = len(data) if usize is None else usize
    psize = len(packed) if psize is None else psize
    crc = crc32(data) if crc is None else crc
    body = pack("<IIBIIBBHI", psize, usize, host, crc, DOSTIME, 29, method,
                len(name), mode)
    if high:
        flags |= 0x100
        body += pack("<II", *high)
    return r3_block(0x74, 0x8000 | flags, body + name + tail) + packed


def r3_pack(blocks, keep=False):
    bits, old = Bits(), None
    for i, toks in enumerate(blocks):
        final = i == len(blocks) - 1
        toks = toks + [(0, 256, 0), (-1, 1, 2) if final else (-1, 1, 1)]
        lens = table_lengths(toks, False)
        flat = sum(lens, [])
        bits.align()
        bits.put(0, 1)
        use_old = keep and old is not None
        bits.put(1 if use_old else 0, 1)
        put_tables(bits, flat, old if use_old else None)
        emit(bits, toks, lens)
        old = flat
    return bits.done() + bytes(4)


def vm_program(size, crc):
    """Bytecode with the length, CRC and XOR byte of a standard RAR filter."""
    for s in range(1 << 20):
        prefix = bytes([s & 0xFF, 0]) + pack("<H", s >> 8) + bytes(size - 8)
        code = prefix + crc_patch(prefix, crc)
        x = 0
        for b in code:
            x ^= b
        if x == 0 and crc32(code) == crc:
            return code
    raise ValueError("no program found")


def vm_num(bits, v):
    if v < 16:
        bits.put(0, 2)
        bits.put(v, 4)
    elif v < 256:
        bits.put(1, 2)
        bits.put(v, 8)
    elif v < 65536:
        bits.put(2, 2)
        bits.put(v, 16)
    else:
        bits.put(3, 2)
        bits.put(v, 32)


def r3_filter(prog, length, reg0=None):
    b = Bits()
    vm_num(b, 0)
    vm_num(b, 0)
    vm_num(b, length)
    if reg0 is not None:
        b.put(1, 7)
        vm_num(b, reg0)
    vm_num(b, len(prog))
    for x in prog:
        b.put(x, 8)
    code = b.done()
    flags = 0x80 | 0x20 | (0x10 if reg0 is not None else 0) | 6
    return [(0, 257, 0), (-1, flags, 8), (-1, len(code) - 7, 8)] + [
        (-1, x, 8) for x in code]


def r3_sample():
    lz = Lz(False)
    lz.lit(b"abcdefgh sample text for rar; ")
    lz.match(12, 9)
    lz.match(5, 3)
    lz.lit(b"XYZ")
    lz.match(40, 45)
    first = lz.take()
    lz.lit(b"second table 0123456789")
    lz.match(20, 70)
    lz.match(9, 2)
    return lz, [first, lz.take()]


@seed("rar.valid__stored-unicode-exttime-symlink-dir")
def _():
    uname = "\u0444\u0430\u0439\u043b.txt"
    enc = bytearray([0x04])
    for i in range(0, len(uname), 4):
        chunk = uname[i:i + 4]
        fl = 0
        for k, ch in enumerate(chunk):
            fl |= (1 if ord(ch) > 255 else 0) << (6 - 2 * k)
        enc.append(fl)
        enc += bytes(ord(ch) & 0xFF for ch in chunk)
    name = b"file.txt\x00" + bytes(enc)
    ext = pack("<H", 0xB890) + b"\x11\x22\x33" + pack("<I", DOSTIME)
    ext += pack("<I", DOSTIME) + b"\x44"
    return (r3_main()
            + r3_file(b"dir", b"", flags=0xE0, mode=0o040755)
            + r3_file(name, TEXT, flags=0x200 | 0x1000, tail=ext)
            + r3_file(b"dir\\win.txt", HELLO, host=2, mode=0x20)
            + r3_file(b"link", b"dir/win.txt", mode=0o120777)
            + R3_END)


@seed("rar.valid__lzss-two-tables-delta-lengths")
def _():
    lz, blocks = r3_sample()
    return r3_main() + r3_file(b"lz.txt", r3_pack(blocks, keep=True), lz.data(),
                               method=0x33) + R3_END


@seed("rar.valid__vm-delta-and-e8e9-filters")
def _():
    raw = bytes((i * 3 + (i % 3) * 40) & 0xFF for i in range(150))
    t1 = r3_filter(vm_program(0x1D, 0x0E06077D), len(raw), 3)
    t1 += [(0, b, 0) for b in delta_encode(raw, 3)]
    code = x86_code(10)
    t2 = r3_filter(vm_program(0x39, 0x3CD7E57E), len(code))
    t2 += [(0, b, 0) for b in e8_encode(code, 0)]
    return (r3_main() + r3_file(b"delta.bin", r3_pack([t1]), raw, method=0x35)
            + r3_file(b"code.bin", r3_pack([t2]), code, method=0x35) + R3_END)


@seed("rar.valid__solid-old-and-short-offsets")
def _():
    lz = Lz(False)
    lz.lit(b"0123456789abcdefghijklmnopqrstuvwxyz")
    lz.match(8, 30)
    lz.match(6, 11)
    lz.match(7, 5)
    lz.old(2, 9)
    lz.old(1, 4)
    lz.rep()
    lz.short(2)
    lz.short(20)
    one = lz.data()
    p1 = r3_pack([lz.take()])
    l2 = Lz(False, one)
    l2.lit(b"solid")
    l2.match(25, 40)
    l2.lit(b"end")
    l2.match(4, 60)
    p2 = r3_pack([l2.take()])
    return (r3_main(0x08) + r3_file(b"one", p1, one, method=0x33)
            + r3_file(b"two", p2, l2.data(), method=0x33, flags=0x10) + R3_END)


@seed("rar.boundary__ppmd-min-and-max-order")
def _():
    sym = 0x41
    code = sym * (0xFFFFFFFF // 257) + 1000
    small = bytes([0xA0 | 1, 0]) + pack(">I", code) + bytes(8)
    big = bytes([0xA0 | 31, 0]) + pack(">I", code) + noise(160)
    return (r3_main() + r3_file(b"one-byte", small, bytes([sym]), method=0x35)
            + r3_file(b"order-max", big, b"", usize=120, method=0x35) + R3_END)


@seed("rar.boundary__match-length-258-window-4m")
def _():
    lz = Lz(False)
    lz.lit(b"Q")
    lz.match(258, 1)
    lz.lit(b"R")
    lz.match(3, 260)
    lz.match(258, 256)
    lz.match(257, 257)
    return (r3_main() + r3_file(b"empty", b"")
            + r3_file(b"max", r3_pack([lz.take()]), lz.data(), method=0x31, flags=0xC0)
            + R3_END)


@seed("rar.semantic__stored-size-mismatch-bad-crc")
def _():
    return (r3_main() + r3_file(b"less", TEXT, usize=10, crc=0x11111111)
            + r3_file(b"more", HELLO, usize=500)
            + r3_file(b"dir-with-data", HELLO, flags=0xE0, mode=0o040755) + R3_END)


@seed("rar.malformed__oversubscribed-huffman-precode")
def _():
    b = Bits()
    b.put(0, 2)
    for _i in range(20):
        b.put(1, 4)
    packed = b.done() + noise(60)
    return (r3_main() + r3_file(b"bad-codes", packed, TEXT, method=0x33) + R3_END)


@seed("rar.truncated__inside-second-lzss-table")
def _():
    lz, blocks = r3_sample()
    first = len(r3_pack(blocks[:1])) - 4
    packed = r3_pack(blocks)
    full = r3_main() + r3_file(b"cut.txt", packed, lz.data(), method=0x33)
    return full[:len(full) - len(packed) + first + 8]


@seed("rar.oversized__64bit-sizes")
def _():
    lz, blocks = r3_sample()
    return (r3_main() + r3_file(b"huge", r3_pack(blocks), lz.data(), method=0x33,
                                psize=0xFFFFFFF0, usize=0xFFFFFFFF, flags=0xC0,
                                high=(0x7FFF, 0x3FFFFFFF)) + R3_END)


# --------------------------------------------------------------------------
# RAR 5
# --------------------------------------------------------------------------
R5_SIG = b"Rar!\x1a\x07\x01\x00"


def vint(n, width=0):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n or len(out) + 1 < width:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def r5_block(kind, body, extra=b"", data=b"", dsize=None, flags=0, xsize=None):
    dsize = len(data) if dsize is None else dsize
    if extra:
        flags |= 1
    if dsize:
        flags |= 2
    h = vint(kind) + vint(flags)
    if extra:
        h += vint(len(extra) if xsize is None else xsize)
    if dsize:
        h += vint(dsize)
    h += body + extra
    h = vint(len(h)) + h
    return pack("<I", crc32(h)) + h + data


def r5_rec(kind, data):
    inner = vint(kind) + data
    return vint(len(inner)) + inner


def r5_main(flags=0, extra=b""):
    return R5_SIG + r5_block(1, vint(flags), extra)


R5_END = r5_block(5, vint(0))


def r5_file(name, packed=b"", data=None, method=0, solid=0, dic=0, extra=b"",
            mode=0o100644, kind=2, fflags=6, usize=None, crc=None, dsize=None,
            width=0):
    data = packed if data is None else data
    usize = len(data) if usize is None else usize
    body = vint(fflags) + vint(usize, width) + vint(mode, width)
    if fflags & 2:
        body += pack("<I", EPOCH)
    if fflags & 4:
        body += pack("<I", crc32(data) if crc is None else crc)
    body += vint(solid << 6 | method << 7 | dic << 10) + vint(1)
    body += vint(len(name)) + name
    return r5_block(kind, body, extra, packed, dsize)


def r5_chunk(bits, last, table):
    body = bits.done()
    size = len(body).to_bytes(max(1, (len(body).bit_length() + 7) // 8), "little")
    fl = ((bits.n - 1) % 8) | (len(size) - 1) << 3 | last << 6 | table << 7
    ck = 0x5A ^ fl
    for b in size:
        ck ^= b
    return bytes([fl, ck]) + size + body


def r5_pack(blocks, share=False):
    out = b""
    common = table_lengths(sum(blocks, []), True) if share else None
    for i, toks in enumerate(blocks):
        lens = common or table_lengths(toks, True)
        bits = Bits()
        table = not share or i == 0
        if table:
            put_tables(bits, sum(lens, []))
        emit(bits, toks, lens)
        out += r5_chunk(bits, int(i == len(blocks) - 1), int(table))
    return out


def r5_filter(kind, length, channels=1):
    t = [(0, 256, 0), (-1, 0, 2), (-1, 0, 8), (-1, 1, 2),
         (-1, length & 0xFF, 8), (-1, length >> 8, 8), (-1, kind, 3)]
    if kind == 0:
        t.append((-1, channels - 1, 5))
    return t


def blake2sp(data):
    leaves = [bytearray() for _ in range(8)]
    for i in range(0, len(data), 64):
        leaves[(i // 64) % 8] += data[i:i + 64]
    root = hashlib.blake2s(fanout=8, depth=2, inner_size=32, node_depth=1,
                           last_node=True)
    for i, leaf in enumerate(leaves):
        root.update(hashlib.blake2s(bytes(leaf), fanout=8, depth=2, inner_size=32,
                                    node_offset=i, node_depth=0,
                                    last_node=(i == 7)).digest())
    return root.digest()


def r5_sample():
    lz = Lz(True)
    lz.lit(b"rar5 sample text with several words; ")
    lz.match(12, 20)
    lz.match(6, 3)
    lz.lit(b"QRS")
    lz.match(30, 50)
    lz.old(1, 11)
    lz.rep()
    lz.old(2, 4)
    return lz


@seed("rar5.valid__stored-extras-owner-blake2-links")
def _():
    htime = r5_rec(3, vint(0x1F) + pack("<III", EPOCH, EPOCH + 1, EPOCH + 2)
                   + pack("<III", 1, 2, 3))
    owner = r5_rec(6, vint(0x0F) + vint(4) + b"user" + vint(5) + b"group"
                   + vint(1000) + vint(1000))
    digest = r5_rec(2, vint(0) + blake2sp(TEXT))
    version = r5_rec(4, vint(0) + vint(2))
    sym = r5_rec(5, vint(1) + vint(0) + vint(5) + b"a.txt")
    hard = r5_rec(5, vint(4) + vint(0) + vint(5) + b"a.txt")
    locator = r5_rec(1, vint(1) + vint(0))
    return (r5_main(0, locator)
            + r5_file(b"CMT", b"a comment\x00", kind=3, fflags=4, mode=0)
            + r5_file(b"dir", mode=0o040755, fflags=3)
            + r5_file(b"a.txt", TEXT, extra=htime + owner + digest + version)
            + r5_file(b"sym", mode=0o120777, fflags=2, extra=sym)
            + r5_file(b"hard", fflags=2, extra=hard) + R5_END)


@seed("rar5.valid__lz-distance-cache")
def _():
    lz = r5_sample()
    lz.match(60, 100)
    return r5_main() + r5_file(b"lz.txt", r5_pack([lz.take()]), lz.data(),
                               method=3) + R5_END


@seed("rar5.valid__delta-e8e9-arm-filters")
def _():
    raw = bytes((i * 5 + (i % 4) * 30) & 0xFF for i in range(128))
    code = x86_code(8)
    code += b"\x90" * (-len(code) % 4)
    toks = r5_filter(0, len(raw), 4) + [(0, b, 0) for b in delta_encode(raw, 4)]
    pos = len(raw)
    toks += r5_filter(2, len(code)) + [(0, b, 0) for b in e8_encode(code, pos)]
    pos += len(code)
    arm, enc = bytearray(), bytearray()
    for k in range(16):
        if k % 2:
            arm += pack("<I", 0xEB000000 | (0x100 + k))
            enc += pack("<I", 0xEB000000 | (0x100 + k + (pos + 4 * k) // 4))
        else:
            arm += pack("<I", 0xE1A00000 | k)
            enc += pack("<I", 0xE1A00000 | k)
    toks += r5_filter(3, len(arm)) + [(0, b, 0) for b in enc]
    data = raw + code + bytes(arm)
    return r5_main() + r5_file(b"filters.bin", r5_pack([toks]), data, method=5) + R5_END


@seed("rar5.valid__solid-shared-table-blocks")
def _():
    lz = r5_sample()
    b1 = lz.take()
    lz.lit(b"words without a new table")
    lz.match(15, 33)
    b2 = lz.take()
    one = lz.data()
    l2 = Lz(True, one)
    l2.lit(b"next file ")
    l2.match(40, 90)
    l2.lit(b"!")
    l2.match(5, 7)
    return (r5_main(4) + r5_file(b"one", r5_pack([b1, b2], share=True), one, method=2)
            + r5_file(b"two", r5_pack([l2.take()]), l2.data(), method=2, solid=1)
            + R5_END)


@seed("rar5.boundary__wide-vints-long-name-empty-file")
def _():
    return (r5_main() + r5_file(b"e", b"", width=10)
            + r5_file(b"n" * 2047, b"1", width=9)
            + r5_file(b"x", b"22", width=2) + R5_END)


@seed("rar5.boundary__min-filter-32-channels-64m-window")
def _():
    raw = b"\x01\x02\x03\x04"
    toks = r5_filter(0, 4, 32) + [(0, b, 0) for b in delta_encode(raw, 32)]
    lz = Lz(True, raw)
    lz.match(2, 1)
    lz.match(4, 4)
    lz.match(260, 1)
    lz.match(3, 257)
    toks += lz.take()
    return r5_main() + r5_file(b"limits", r5_pack([toks]), bytes(lz.out), method=1,
                               dic=9) + R5_END


@seed("rar5.semantic__wrong-hashes-and-stored-size")
def _():
    bad = r5_rec(2, vint(0) + bytes(range(32)))
    return (r5_main() + r5_file(b"hash", TEXT, extra=bad, crc=0x12345678)
            + r5_file(b"size", HELLO, usize=300)
            + r5_file(b"dir", HELLO, fflags=7, mode=0o040755)
            + r5_file(b"unknown-size", HELLO, fflags=0x0E) + R5_END)


@seed("rar5.malformed__repeat-code-at-table-start")
def _():
    bits = Bits()
    pre = flat_lengths([16, 17, 18, 19], 20)
    for ln in pre:
        bits.put(ln, 4)
    codes = canon(pre)
    bits.put(*codes[16])
    bits.put(7, 3)
    for _i in range(4):
        bits.put(*codes[19])
        bits.put(127, 7)
    packed = r5_chunk(bits, 1, 1)
    return r5_main() + r5_file(b"bad-table", packed, TEXT, method=3) + R5_END


@seed("rar5.truncated__inside-second-block")
def _():
    lz = r5_sample()
    b1 = lz.take()
    lz.lit(b"this block is cut in the middle")
    b2 = lz.take()
    first = len(r5_pack([b1]))
    packed = r5_pack([b1, b2])
    full = r5_main() + r5_file(b"cut", packed, lz.data(), method=3)
    return full[:len(full) - len(packed) + first + 12]


@seed("rar5.oversized__unpacked-packed-and-record-size")
def _():
    lz = r5_sample()
    packed = r5_pack([lz.take()])
    rec = vint(1 << 20) + vint(6) + vint(1) + vint(1 << 18) + b"user"
    return (r5_main() + r5_file(b"huge", packed, lz.data(), method=3, usize=1 << 60,
                                dic=8)
            + r5_file(b"far", HELLO, usize=1 << 50, dsize=1 << 50, extra=rec) + R5_END)


# --------------------------------------------------------------------------
# xar
# --------------------------------------------------------------------------
HASHES = {0: None, 1: "sha1", 2: "md5"}


class Xar:
    def __init__(self, alg=1):
        self.alg = alg
        self.hash = HASHES[alg]
        self.heap = bytearray(hashlib.new(self.hash).digest_size if self.hash else 0)

    def data(self, data, enc="gzip", tag="data", attrs="", **over):
        body = {"gzip": lambda d: zlib.compress(d, 9), "bzip2": bz2.compress,
                "xz": lzma.compress,
                "lzma": lambda d: lzma.compress(d, format=lzma.FORMAT_ALONE),
                "octet": lambda d: d}[enc](data)
        style = "application/" + ("octet-stream" if enc == "octet" else "x-" + enc)
        off = over.get("offset", len(self.heap))
        self.heap += body
        h = self.hash or "sha1"
        arch = over.get("archived", hashlib.new(h, body).hexdigest())
        extr = over.get("extracted", hashlib.new(h, data).hexdigest())
        return (f'<{tag}{attrs}>{over.get("inner", "")}'
                f'<length>{over.get("length", len(body))}</length>'
                f'<offset>{off}</offset><size>{over.get("size", len(data))}</size>'
                f'<encoding style="{style}"/>'
                f'<archived-checksum style="{h}">{arch}</archived-checksum>'
                f'<extracted-checksum style="{h}">{extr}</extracted-checksum></{tag}>')

    def build(self, files, raw=None, bad_digest=False, usize=None):
        ck = ""
        if self.hash:
            n = hashlib.new(self.hash).digest_size
            ck = (f'<checksum style="{self.hash}"><offset>0</offset>'
                  f'<size>{n}</size></checksum>')
        xml = raw if raw is not None else (
            '<?xml version="1.0" encoding="UTF-8"?>\n<xar><toc>'
            '<creation-time>2023-11-14T22:13:20</creation-time>'
            + ck + files + '</toc></xar>')
        xml = xml.encode()
        toc = zlib.compress(xml, 9)
        if self.hash:
            d = hashlib.new(self.hash, toc).digest()
            if bad_digest:
                d = bytes(b ^ 0xFF for b in d)
            self.heap[:len(d)] = d
        return (pack(">IHHQQI", 0x78617221, 28, 1, len(toc),
                     len(xml) if usize is None else usize, self.alg)
                + toc + bytes(self.heap))


def xfile(ident, name, inner="", kind="file", mode="0644"):
    nm = name if name.startswith("<") else f"<name>{name}</name>"
    ty = kind if kind.startswith("<") else f"<type>{kind}</type>"
    return (f'<file id="{ident}">{nm}{ty}<mode>{mode}</mode><uid>1000</uid>'
            f'<gid>1000</gid><user>user</user><group>group</group>'
            f'<mtime>2023-11-14T22:13:20Z</mtime><atime>2023-11-14T22:13:21Z</atime>'
            f'<ctime>2023-11-14T22:13:22Z</ctime>{inner}</file>')


@seed("xar.valid__gzip-sha1-nested-dir")
def _():
    x = Xar(1)
    child = xfile(2, "a.txt", x.data(TEXT)) + xfile(3, "b.txt", x.data(HELLO, "octet"))
    return x.build(xfile(1, "dir", child, "directory", "0755"))


@seed("xar.valid__bzip2-md5-extended-attributes")
def _():
    x = Xar(2)
    d = x.data(TEXT, "bzip2")
    e = x.data(b"attribute value", "gzip", "ea", ' id="0"',
               inner="<name>user.comment</name><fstype>ext3</fstype>")
    return x.build(xfile(1, "ea.txt", d + e))


@seed("xar.valid__xz-lzma-without-toc-checksum")
def _():
    x = Xar(0)
    return x.build(xfile(1, "a.xz", x.data(TEXT, "xz"))
                   + xfile(2, "b.lzma", x.data(TEXT[::-1], "lzma")))


@seed("xar.valid__links-devices-flags-base64-name")
def _():
    x = Xar(1)
    d = x.data(HELLO)
    fl = ("<flags><UserNoDump/><UserImmutable/></flags>"
          "<ext2><NoAtime/><Immutable/></ext2><inode>42</inode><deviceno>7</deviceno>")
    return x.build(
        xfile(1, '<name enctype="base64">w6kudHh0</name>', d + fl,
              '<type link="original">hardlink</type>')
        + xfile(2, "hard", "", '<type link="1">hardlink</type>')
        + xfile(3, "sym", '<link type="file">hard</link>', "symlink", "0777")
        + xfile(4, "chr", "<device><major>1</major><minor>3</minor></device>",
                "character special")
        + xfile(5, "blk", "<device><major>8</major><minor>0</minor></device>",
                "block special")
        + xfile(6, "pipe", "", "fifo") + xfile(7, "sock", "", "socket"))


@seed("xar.boundary__zero-length-and-integer-limits")
def _():
    x = Xar(1)
    lim = ("<inode>9223372036854775807</inode><deviceno>9223372036854775808</deviceno>"
           "<uid>4294967295</uid><gid>4294967296</gid>")
    return x.build(xfile(0, "zero", x.data(b"", "octet") + lim)
                   + xfile(18446744073709551615, "one", x.data(b"1", "octet"), mode="7777")
                   + xfile(1, "", x.data(b"", "gzip"), mode="0"))


@seed("xar.boundary__nesting-64-directories")
def _():
    x = Xar(1)
    inner = xfile(65, "leaf", x.data(HELLO))
    for i in range(64, 0, -1):
        inner = f'<file id="{i}"><name>d{i}</name><type>directory</type>{inner}</file>'
    return x.build(inner)


@seed("xar.semantic__wrong-digests-overlapping-heap")
def _():
    x = Xar(1)
    a = x.data(TEXT, archived="00" * 20, extracted="ff" * 20)
    b = x.data(HELLO, offset=22, size=3)
    c = x.data(HELLO, "octet", offset=0)
    return x.build(xfile(1, "a", a) + xfile(1, "b", b) + xfile(2, "c", c),
                   bad_digest=True)


@seed("xar.malformed__mismatched-xml-tags")
def _():
    x = Xar(1)
    d = x.data(HELLO)
    raw = ('<?xml version="1.0" encoding="UTF-8"?><xar><toc>'
           '<checksum style="sha1"><offset>0</offset><size>20</size></checksum>'
           + xfile(1, "good", d)
           + '<file id="x2"><name enctype="base64">@@=!</name><type link="zz">hardlink'
             '</type><mode>99z</mode><mtime>2023-99-99T</mtime><data><length>-5</length>'
             '</file></data></toc>')
    return x.build("", raw=raw)


@seed("xar.truncated__inside-heap-xz-stream")
def _():
    x = Xar(1)
    full = x.build(xfile(1, "a", x.data(HELLO)) + xfile(2, "b", x.data(TEXT, "xz")))
    return full[:-50]


@seed("xar.oversized__length-size-beyond-heap")
def _():
    x = Xar(1)
    a = x.data(TEXT, size=1 << 62, length=1 << 61)
    b = x.data(HELLO, "octet", offset=1 << 60, size=1 << 60, length=1 << 60)
    return x.build(xfile(1, "huge", a) + xfile(2, "far", b))


# --------------------------------------------------------------------------
# ISO 9660
# --------------------------------------------------------------------------
SECTOR = 2048
ISODATE = bytes([123, 11, 14, 22, 13, 20, 0])


def both16(n):
    return pack("<H", n) + pack(">H", n)


def both32(n):
    return pack("<I", n) + pack(">I", n)


def iso_rec(name, lba, size, flags=0, su=b""):
    body = both32(lba) + both32(size) + ISODATE + bytes([flags, 0, 0]) + both16(1)
    body += bytes([len(name)]) + name
    if len(name) % 2 == 0:
        body += b"\0"
    body += su
    if len(body) % 2:
        body += b"\0"
    return bytes([len(body) + 2, 0]) + body


def iso_vd(kind, root, blocks, escape=b""):
    b = bytearray(SECTOR)
    b[0] = kind
    b[1:7] = b"CD001\x01"
    b[8:40] = b"LINUX".ljust(32)
    b[40:72] = b"SEED".ljust(32)
    b[80:88] = both32(blocks)
    b[88:88 + len(escape)] = escape
    b[120:124] = both16(1)
    b[124:128] = both16(1)
    b[128:132] = both16(SECTOR)
    b[132:140] = both32(10)
    b[140:144] = pack("<I", 19)
    b[148:152] = pack(">I", 20)
    b[156:190] = root
    b[190:813] = b" " * 623
    b[813:881] = (b"0" * 16 + b"\0") * 4
    b[881] = 1
    return bytes(b)


def iso_dir(lba, records, parent=None, su=b"", size=SECTOR):
    return (iso_rec(b"\0", lba, size, 2, su) + iso_rec(b"\1", parent or lba, SECTOR, 2)
            + b"".join(records))


def iso_image(sectors, blocks=26, volume=None, extra_vd=None):
    volume = blocks if volume is None else volume
    img = bytearray(blocks * SECTOR)

    def put(lba, data):
        if (lba * SECTOR + len(data)) > len(img):
            raise ValueError("sector outside of the image")
        img[lba * SECTOR:lba * SECTOR + len(data)] = data

    term = b"\xffCD001\x01"
    put(16, iso_vd(1, iso_rec(b"\0", 21, SECTOR, 2), volume))
    if extra_vd:
        put(17, extra_vd)
        put(18, term)
    else:
        put(17, term)
    put(19, b"\1\0" + pack("<IH", 21, 1) + b"\0\0")
    put(20, b"\1\0" + pack(">IH", 21, 1) + b"\0\0")
    for lba, data in sectors.items():
        put(lba, data)
    return bytes(img)


def susp(sig, data):
    return sig + bytes([4 + len(data), 1]) + data


SP = susp(b"SP", b"\xbe\xef\x00")


def rr_px(mode, nlink=1, ino=1):
    return susp(b"PX", both32(mode) + both32(nlink) + both32(1000) + both32(1000)
                + both32(ino))


def rr_nm(name, flags=0):
    return susp(b"NM", bytes([flags]) + name)


def rr_ce(lba, off, size):
    return susp(b"CE", both32(lba) + both32(off) + both32(size))


RR_TF = susp(b"TF", b"\x0e" + ISODATE * 3)


def zisofs(data):
    blocks = [zlib.compress(data[i:i + 32768], 9) for i in range(0, len(data), 32768)]
    pos = 16 + 4 * (len(blocks) + 1)
    ptrs = [pos]
    for b in blocks:
        pos += len(b)
        ptrs.append(pos)
    return (b"\x37\xe4\x53\x96\xc9\xdb\xd6\x07" + pack("<IBBH", len(data), 4, 15, 0)
            + b"".join(pack("<I", p) for p in ptrs) + b"".join(blocks))


def rr_zf(size):
    return susp(b"ZF", b"pz\x04\x0f" + both32(size))


@seed("iso9660.valid__rockridge-symlink-device-continuation")
def _():
    cont = rr_nm(b"-continued-name.txt") + RR_TF
    link = susp(b"SL", b"\0" + b"\x08\0" + b"\x04\0" + b"\0\x03usr" + b"\0\x03lib")
    root = iso_dir(21, [
        iso_rec(b"DEV.;1", 0, 0, 0, rr_px(0o020644, 1, 5) + rr_nm(b"dev")
                + susp(b"PN", both32(1) + both32(3))),
        iso_rec(b"FILE.TXT;1", 24, len(TEXT), 0,
                rr_px(0o100644, 1, 2) + rr_nm(b"file", 1) + rr_ce(23, 0, len(cont))),
        iso_rec(b"LINK.;1", 0, 0, 0, rr_px(0o120777, 1, 3) + rr_nm(b"link") + link),
        iso_rec(b"SUB", 22, SECTOR, 2, rr_px(0o040755, 2, 4) + rr_nm(b"sub") + RR_TF),
    ], su=SP + rr_px(0o040755, 3, 1))
    sub = iso_dir(22, [iso_rec(b"B.;1", 25, len(HELLO), 0,
                               rr_px(0o100600, 1, 6) + rr_nm(b"b"))], 21)
    return iso_image({21: root, 22: sub, 23: cont, 24: TEXT, 25: HELLO})


@seed("iso9660.valid__joliet-unicode-names")
def _():
    root = iso_dir(21, [iso_rec(b"A.TXT;1", 24, len(TEXT)),
                        iso_rec(b"B.TXT;1", 25, len(HELLO))])
    n1 = "\u65e5\u672c\u8a9e.txt;1".encode("utf-16-be")
    n2 = "long mixed Case name.txt;1".encode("utf-16-be")
    jol = iso_dir(22, [iso_rec(n2, 25, len(HELLO)), iso_rec(n1, 24, len(TEXT))])
    svd = iso_vd(2, iso_rec(b"\0", 22, SECTOR, 2), 26, b"%/E")
    return iso_image({21: root, 22: jol, 24: TEXT, 25: HELLO}, extra_vd=svd)


@seed("iso9660.valid__zisofs-two-blocks")
def _():
    data = (TEXT * 160)[:40000]
    z = zisofs(data)
    root = iso_dir(21, [iso_rec(b"Z.TXT;1", 24, len(z), 0,
                                rr_px(0o100644, 1, 2) + rr_nm(b"z.txt")
                                + rr_zf(len(data)))],
                   su=SP + rr_px(0o040755, 2, 1))
    return iso_image({21: root, 24: z})


@seed("iso9660.valid__el-torito-multi-extent")
def _():
    boot = bytearray(SECTOR)
    boot[0:7] = b"\0CD001\x01"
    boot[7:30] = b"EL TORITO SPECIFICATION"
    boot[71:75] = pack("<I", 22)
    val = bytearray(b"\1\0\0\0" + b"SEED".ljust(24, b"\0") + b"\0\0\x55\xaa")
    total = sum(struct.unpack("<16H", bytes(val)))
    val[28:30] = pack("<H", -total & 0xFFFF)
    cat = bytes(val) + b"\x88\0\0\0\0\0\1\0" + pack("<I", 23) + bytes(20)
    root = iso_dir(21, [
        iso_rec(b"BIG.BIN;1", 24, SECTOR, 0x80),
        iso_rec(b"BIG.BIN;1", 25, 100, 0),
        iso_rec(b"BOOT.IMG;1", 23, 512),
    ])
    return iso_image({21: root, 22: cat, 23: b"\xeb\xfe" + bytes(508) + b"\x55\xaa",
                      24: noise(64) * 32, 25: b"tail" * 25}, extra_vd=bytes(boot))


@seed("iso9660.boundary__empty-files-longest-records")
def _():
    big = iso_rec(b"L" * 219 + b";1", 24, 1)
    root = iso_dir(21, [
        iso_rec(b"EMPTY.;1", 0, 0),
        iso_rec(b"EMPTY2.;1", 24, 0),
        iso_rec(b"FULL.;1", 25, SECTOR),
        big,
    ])
    return iso_image({21: root, 24: b"1", 25: b"F" * SECTOR})


@seed("iso9660.boundary__continuation-ends-at-sector-end")
def _():
    part = rr_nm(b"m" * 200, 1) + rr_nm(b"n" * 50, 0)
    off = SECTOR - len(part)
    root = iso_dir(21, [
        iso_rec(b"F.;1", 24, len(HELLO), 0, rr_px(0o100644, 0xFFFFFFFF, 2)
                + rr_nm(b"", 1) + rr_ce(23, off, len(part))),
        iso_rec(b"G.;1", 25, 1, 0, rr_px(0o100644, 0, 0) + rr_nm(b"g")
                + rr_ce(23, SECTOR - 1, 1)),
    ], su=SP + rr_px(0o040755))
    return iso_image({21: root, 23: bytes(off) + part, 24: HELLO, 25: b"g"})


@seed("iso9660.semantic__directory-loop-shared-extents")
def _():
    odd = bytearray(iso_rec(b"ODD.;1", 24, 100))
    odd[14:18] = pack(">I", 7)
    root = iso_dir(21, [
        iso_rec(b"A.;1", 24, len(TEXT)),
        iso_rec(b"B.;1", 24, len(TEXT) - 50),
        bytes(odd),
        iso_rec(b"SUB", 22, SECTOR, 2),
    ])
    sub = iso_dir(22, [iso_rec(b"LOOP", 21, SECTOR, 2),
                       iso_rec(b"SELF", 22, SECTOR, 2)], 21)
    return iso_image({21: root, 22: sub, 24: TEXT})


@seed("iso9660.malformed__bad-susp-lengths")
def _():
    bad = bytearray(iso_rec(b"NAME.;1", 25, len(HELLO)))
    bad[32] = 200
    root = iso_dir(21, [
        iso_rec(b"A.;1", 24, len(HELLO), 0,
                rr_px(0o100644) + b"NM\x03\x01" + b"SL\x00\x01"),
        iso_rec(b"B.;1", 24, len(HELLO), 0,
                susp(b"PX", b"\1\2\3") + susp(b"SL", b"\0\0\xf0abc") + b"NM\xff\x01\0x"),
        bytes(bad),
    ], su=SP + rr_px(0o040755))
    return iso_image({21: root, 24: HELLO, 25: HELLO})


@seed("iso9660.truncated__inside-file-data")
def _():
    root = iso_dir(21, [
        iso_rec(b"A.;1", 23, len(HELLO), 0, rr_px(0o100644, 1, 2) + rr_nm(b"a")),
        iso_rec(b"B.;1", 24, 2 * SECTOR, 0, rr_px(0o100644, 1, 3) + rr_nm(b"b")),
    ], su=SP + rr_px(0o040755))
    img = iso_image({21: root, 23: HELLO, 24: b"cut here" * 512})
    return img[:24 * SECTOR + 700]


@seed("iso9660.oversized__file-zisofs-continuation-sizes")
def _():
    z = bytearray(zisofs(TEXT))
    z[8:12] = pack("<I", 0x7FFFFFFF)
    root = iso_dir(21, [
        iso_rec(b"Z.;1", 23, len(z), 0, rr_px(0o100644, 1, 2) + rr_nm(b"z")
                + rr_zf(0x7FFFFFFF)),
        iso_rec(b"HUGE.;1", 24, 0xFFFFFFFF, 0, rr_px(0o100644, 1, 3) + rr_nm(b"huge")),
        iso_rec(b"CE.;1", 25, 4, 0, rr_px(0o100644, 1, 4) + rr_ce(22, 0, 0x7FFFFFFF)),
    ], su=SP + rr_px(0o040755))
    return iso_image({21: root, 22: rr_nm(b"ce"), 23: bytes(z), 24: HELLO, 25: b"data"},
                     volume=0xFFFFFFFF)


# --------------------------------------------------------------------------
def main():
    if len(sys.argv) != 2:
        print("usage: generate.py OUTPUT_DIR", file=sys.stderr)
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