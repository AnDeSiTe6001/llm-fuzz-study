```python
#!/usr/bin/env python3
"""Generate deterministic seed files for fuzzing libarchive's archive readers."""
import bz2
import hashlib
import hmac
import lzma
import os
import struct
import sys
import zlib

SEEDS = []


def seed(fmt, part, desc):
    def deco(fn):
        SEEDS.append((f"{fmt}.{part}__{desc}", fn))
        return fn
    return deco


def crc32(b):
    return zlib.crc32(b) & 0xFFFFFFFF


def deflate(b):
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(b) + c.flush()


LZMA1 = {"id": lzma.FILTER_LZMA1, "dict_size": 65536, "lc": 3, "lp": 0, "pb": 2}
LZMA2 = {"id": lzma.FILTER_LZMA2, "dict_size": 65536, "lc": 3, "lp": 0, "pb": 2}
LZMA_PROPS = b"\x5d" + struct.pack("<I", 65536)


def raw_lzma(b, *filters):
    return lzma.compress(b, format=lzma.FORMAT_RAW, filters=list(filters))


TEXT = b"The quick brown fox jumps over the lazy dog. " * 6
X86 = b"\x55\x89\xe5" + b"".join(
    b"\xe8" + struct.pack("<i", 64 - 8 * i) + b"\x90\x31\xc0" for i in range(16)
) + b"\xc9\xc3" + b"\x90" * 8
DOSTIME = (44 << 25) | (5 << 21) | (17 << 16) | (12 << 11) | (34 << 5) | 28

# --------------------------------------------------------------------------
# ZIP
# --------------------------------------------------------------------------


def _make_sbox():
    s = [0] * 256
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
        s[p] = x ^ 0x63
        if p == 1:
            break
    s[0] = 0x63
    return s


SBOX = _make_sbox()


def xtime(a):
    return ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 255


def aes_expand(key):
    nk = len(key) // 4
    rounds = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (rounds + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = [SBOX[x] for x in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = xtime(rcon)
        elif nk > 6 and i % nk == 4:
            t = [SBOX[x] for x in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(rounds + 1)]


def aes_block(rk, block):
    s = [a ^ b for a, b in zip(block, rk[0])]
    for r in range(1, len(rk)):
        s = [SBOX[x] for x in s]
        s = [s[row + 4 * ((c + row) % 4)] for c in range(4) for row in range(4)]
        if r != len(rk) - 1:
            out = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                t = a[0] ^ a[1] ^ a[2] ^ a[3]
                out += [a[i] ^ t ^ xtime(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
            s = out
        s = [a ^ b for a, b in zip(s, rk[r])]
    return bytes(s)


def winzip_aes(data, strength=3):
    klen = {1: 16, 2: 24, 3: 32}[strength]
    salt = bytes(range(1, klen // 2 + 1))
    k = hashlib.pbkdf2_hmac("sha1", b"secret", salt, 1000, 2 * klen + 2)
    rk = aes_expand(k[:klen])
    ct = bytearray()
    for i in range(0, len(data), 16):
        ks = aes_block(rk, (i // 16 + 1).to_bytes(16, "little"))
        ct += bytes(a ^ b for a, b in zip(data[i:i + 16], ks))
    mac = hmac.new(k[klen:2 * klen], bytes(ct), hashlib.sha1).digest()[:10]
    return salt + k[2 * klen:] + bytes(ct) + mac


def aes_extra(strength, method, version=2):
    return struct.pack("<HHH2sBH", 0x9901, 7, version, b"AE", strength, method)


_CRCTAB = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = (_c >> 1) ^ (0xEDB88320 if _c & 1 else 0)
    _CRCTAB.append(_c)


def zipcrypt(data, check):
    k = [0x12345678, 0x23456789, 0x34567890]

    def upd(c):
        k[0] = (k[0] >> 8) ^ _CRCTAB[(k[0] ^ c) & 255]
        k[1] = ((k[1] + (k[0] & 255)) * 134775813 + 1) & 0xFFFFFFFF
        k[2] = (k[2] >> 8) ^ _CRCTAB[(k[2] ^ (k[1] >> 24)) & 255]

    for c in b"secret":
        upd(c)
    out = bytearray()
    for c in bytes(range(11)) + bytes([check]) + data:
        t = (k[2] | 2) & 0xFFFF
        out.append(c ^ (((t * (t ^ 1)) >> 8) & 255))
        upd(c)
    return bytes(out)


def zent(name, data=b"", method=0, payload=None, flags=0, extra=b"", cextra=None,
         attr=0o100644 << 16, dd=0, crc=None, ver=20, csize=None, usize=None,
         comment=b""):
    payload = data if payload is None else payload
    return dict(
        name=name, method=method, payload=payload, flags=flags | (8 if dd else 0),
        extra=extra, cextra=extra if cextra is None else cextra, attr=attr, dd=dd,
        crc=crc32(data) if crc is None else crc, ver=ver,
        csize=len(payload) if csize is None else csize,
        usize=len(data) if usize is None else usize, comment=comment)


def zloc(e):
    crc, cs, us = e["crc"], e["csize"], e["usize"]
    tail = b""
    if e["dd"]:
        tail = b"PK\x07\x08" + struct.pack("<IQQ" if e["dd"] == 8 else "<III", crc, cs, us)
        crc = 0
        cs = us = 0xFFFFFFFF if e["dd"] == 8 else 0
    return (b"PK\x03\x04" + struct.pack(
        "<HHHIIIIHH", e["ver"], e["flags"], e["method"], DOSTIME_ZIP, crc, cs, us,
        len(e["name"]), len(e["extra"])) + e["name"] + e["extra"] + e["payload"] + tail)


DOSTIME_ZIP = DOSTIME


def zcen(e, off):
    return (b"PK\x01\x02" + struct.pack(
        "<HHHHIIIIHHHHHII", 0x031E, e["ver"], e["flags"], e["method"], DOSTIME_ZIP,
        e["crc"], e["csize"], e["usize"], len(e["name"]), len(e["cextra"]),
        len(e["comment"]), 0, 0, e["attr"], off) + e["name"] + e["cextra"] + e["comment"])


def eocd(n, size, off, comment=b""):
    return b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, n, n, size, off, len(comment)) + comment


def zfile(entries, zip64=False, end=True, comment=b"", n64=None):
    out, cd = b"", b""
    for e in entries:
        cd += zcen(e, len(out))
        out += zloc(e)
    off = len(out)
    out += cd
    if zip64:
        n = len(entries) if n64 is None else n64
        pos = len(out)
        out += b"PK\x06\x06" + struct.pack("<QHHIIQQQQ", 44, 45, 45, 0, 0, n, n, len(cd), off)
        out += b"PK\x06\x07" + struct.pack("<IQI", 0, pos, 1)
        out += eocd(0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, comment)
    elif end:
        out += eocd(len(entries), len(cd), off, comment)
    return out


def zx(tag, body):
    return struct.pack("<HH", tag, len(body)) + body


@seed("zip", "valid", "streamed-data-descriptors-zip64")
def _():
    # No end-of-central-directory record: forces the streaming reader.
    return zfile([
        zent(b"stream/deflate.txt", TEXT, 8, deflate(TEXT), dd=4),
        zent(b"stream/deflate64bit.txt", TEXT[:90], 8, deflate(TEXT[:90]), dd=8,
             extra=zx(1, bytes(16)), cextra=b"", ver=45),
        zent(b"stream/stored.txt", b"stored, length at end", 0, dd=4),
        zent(b"stream/dir/", attr=0o40755 << 16),
    ], end=False)


@seed("zip", "valid", "bzip2-lzma-xz-methods")
def _():
    lz = b"\x09\x14\x05\x00" + LZMA_PROPS + raw_lzma(TEXT, LZMA1)
    return zfile([
        zent(b"a.bz2", TEXT, 12, bz2.compress(TEXT), ver=46),
        zent(b"b.lzma", TEXT, 14, lz, flags=2, ver=63),
        zent(b"c.xz", TEXT, 95, lzma.compress(TEXT, check=lzma.CHECK_CRC32), ver=63),
    ])


@seed("zip", "valid", "zip64-directory-extras-symlink-macosx")
def _():
    ut = zx(0x5455, b"\x07" + struct.pack("<III", 1700000000, 1700000001, 1700000002))
    utc = zx(0x5455, b"\x07" + struct.pack("<I", 1700000000))
    ux = zx(0x7875, b"\x01\x04" + struct.pack("<I", 1000) + b"\x04" + struct.pack("<I", 100))
    ntfs = zx(0x000A, bytes(4) + struct.pack("<HHQQQ", 1, 24, *([133444736000000000] * 3)))
    upath = zx(0x7075, b"\x01" + struct.pack("<I", crc32(b"caf_.txt")) + "caf\u00e9.txt".encode())
    old = zx(0x5855, struct.pack("<IIHH", 1700000001, 1700000000, 1000, 100))
    d = b"zip64 data"
    z64 = zx(1, struct.pack("<QQ", len(d), len(d)))
    apple = (struct.pack(">II16xHIII", 0x00051607, 0x00020000, 1, 9, 38, 32) + bytes(32))
    return zfile([
        zent(b"caf_.txt", b"unicode path", extra=ut + ux + upath, cextra=utc + ux + upath),
        zent(b"link", b"caf_.txt", attr=0o120777 << 16, extra=old),
        zent(b"big.bin", d, extra=z64, csize=0xFFFFFFFF, usize=0xFFFFFFFF, ver=45),
        zent(b"ntfs.txt", b"ntfs", extra=ntfs, comment=b"entry comment"),
        zent(b"__MACOSX/._ntfs.txt", apple, 8, deflate(apple)),
    ], zip64=True, comment=b"archive comment")


@seed("zip", "valid", "pkware-and-winzip-aes-encryption")
def _():
    c = deflate(TEXT)
    return zfile([
        zent(b"trad.txt", TEXT, 8, zipcrypt(c, crc32(TEXT) >> 24), flags=1),
        zent(b"aes256.txt", TEXT, 99, winzip_aes(c, 3), flags=1, crc=0,
             extra=aes_extra(3, 8), ver=51),
        zent(b"aes128.txt", b"stored aes", 99, winzip_aes(b"stored aes", 1), flags=1,
             extra=aes_extra(1, 0, 1), ver=51),
    ])


@seed("zip", "boundary", "zero-length-and-32bit-sentinel-sizes")
def _():
    d = b"x"
    return zfile([
        zent(b"", b""),
        zent(b"empty-deflate", b"", 8, deflate(b"")),
        zent(b"one", d),
        zent(b"max-minus-one", d, usize=0xFFFFFFFE),
        zent(b"sentinel", d, csize=0xFFFFFFFF, usize=0xFFFFFFFF, ver=45,
             extra=zx(1, struct.pack("<QQ", 1, 1))),
        zent(b"int64max", d, usize=0xFFFFFFFF, ver=45,
             extra=zx(1, struct.pack("<Q", 2**63 - 1))),
    ])


@seed("zip", "boundary", "encrypted-entries-at-minimum-size")
def _():
    full = winzip_aes(b"", 3)
    return zfile([
        zent(b"trad12", b"", 0, zipcrypt(b"", 0), flags=1),
        zent(b"aes28", b"", 99, full, flags=1, crc=0, extra=aes_extra(3, 0)),
        zent(b"aes27", b"", 99, full[:-1], flags=1, crc=0, extra=aes_extra(3, 0)),
        zent(b"trad11", b"", 0, zipcrypt(b"", 0)[:11], flags=1),
    ])


@seed("zip", "semantic", "ppmd8-stream-with-contradictory-sizes")
def _():
    # A run of zero bytes makes the range decoder emit the first symbol each time.
    prop = struct.pack("<H", (6 - 1) | ((1 - 1) << 4) | (0 << 12))
    payload = prop + bytes(40) + b"\xff" * 24
    e = zent(b"ppmd.bin", bytes(300), 98, payload, crc=0x12345678, ver=63)
    f = zent(b"mismatch.txt", TEXT, 8, deflate(TEXT), usize=7)
    out = zloc(e)
    off2 = len(out)
    out += zloc(f)
    f2 = dict(f, name=b"other-name.txt", method=0, usize=len(TEXT))
    cd = zcen(e, 0) + zcen(f2, off2)
    return out + cd + eocd(2, len(cd), len(out))


@seed("zip", "malformed", "broken-extra-field-records")
def _():
    return zfile([
        zent(b"short-ut", b"a", extra=zx(0x5455, b"\x07\x01\x02")),
        zent(b"overrun", b"b", extra=struct.pack("<HH", 0x7875, 200) + b"\x01\x04"),
        zent(b"aes-short", b"c", 99, flags=1, extra=zx(0x9901, b"\x02\x00A")),
        zent(b"zip64-short", b"d", csize=0xFFFFFFFF, usize=0xFFFFFFFF, extra=zx(1, b"\x01\x02\x03")),
        zent(b"lx", b"e", extra=zx(0x6C78, b"\x7f\x01")),
        zent(b"lzma-props", b"f", 14, b"\x09\x14\x06\x00" + bytes(12)),
    ])


@seed("zip", "truncated", "lzma-entry-cut-in-data")
def _():
    lz = b"\x09\x14\x05\x00" + LZMA_PROPS + raw_lzma(TEXT, LZMA1)
    first = zloc(zent(b"whole.txt", TEXT, 8, deflate(TEXT)))
    second = zloc(zent(b"cut.lzma", TEXT, 14, lz, flags=2))
    return first + second[:30 + 8 + len(lz) // 2]


@seed("zip", "oversized", "zip64-huge-entry-count-and-sizes")
def _():
    big = zx(1, struct.pack("<QQ", 2**62, 2**61))
    return zfile([
        zent(b"huge-stored", b"tiny", csize=0xFFFFFFFF, usize=0xFFFFFFFF, extra=big, ver=45),
        zent(b"huge-deflate", TEXT, 8, deflate(TEXT), csize=0xFFFFFFFF, usize=0xFFFFFFFF,
             extra=big, ver=45),
    ], zip64=True, n64=2**60)


# --------------------------------------------------------------------------
# 7-Zip
# --------------------------------------------------------------------------


def n7(v):
    first, mask = 0, 0x80
    for i in range(8):
        if v < 1 << (7 * (i + 1)):
            return bytes([first | (v >> (8 * i))]) + (v & ((1 << (8 * i)) - 1)).to_bytes(i, "little")
        first |= mask
        mask >>= 1
    return b"\xff" + v.to_bytes(8, "little")


def coder(cid, props=b"", nin=1, nout=1):
    cplx = nin != 1 or nout != 1
    out = bytes([len(cid) | (0x10 if cplx else 0) | (0x20 if props else 0)]) + cid
    if cplx:
        out += n7(nin) + n7(nout)
    if props:
        out += n7(len(props)) + props
    return out


def folder(coders, binds=(), packed=()):
    out = n7(len(coders)) + b"".join(coders)
    for i, o in binds:
        out += n7(i) + n7(o)
    return out + b"".join(n7(p) for p in packed)


C_COPY = coder(b"\x00")
C_LZMA = coder(b"\x03\x01\x01", LZMA_PROPS)
C_LZMA2 = coder(b"\x21", b"\x08")
C_DEFLATE = coder(b"\x04\x01\x08")
C_BZIP2 = coder(b"\x04\x02\x02")
C_BCJ = coder(b"\x03\x03\x01\x03")


def c_ppmd(order, mem):
    return coder(b"\x03\x04\x01", struct.pack("<BI", order, mem))


def bitvec(bits):
    out = bytearray((len(bits) + 7) // 8)
    for i, b in enumerate(bits):
        if b:
            out[i // 8] |= 0x80 >> (i % 8)
    return bytes(out)


def z7streams(folders, pos=0, subs=True):
    """folders: list of (folder bytes, unpack sizes, packed streams, contents)."""
    packs = [p for f in folders for p in f[2]]
    out = b"\x06" + n7(pos) + n7(len(packs)) + b"\x09" + b"".join(n7(len(p)) for p in packs) + b"\x00"
    out += b"\x07\x0b" + n7(len(folders)) + b"\x00" + b"".join(f[0] for f in folders)
    out += b"\x0c" + b"".join(n7(s) for f in folders for s in f[1])
    if not subs:
        out += b"\x0a\x01" + b"".join(struct.pack("<I", crc32(f[3][0])) for f in folders)
        return out + b"\x00\x00"
    out += b"\x00\x08\x0d" + b"".join(n7(len(f[3])) for f in folders)
    sizes = b"".join(n7(len(c)) for f in folders for c in f[3][:-1])
    if sizes:
        out += b"\x09" + sizes
    out += b"\x0a\x01" + b"".join(struct.pack("<I", crc32(c)) for f in folders for c in f[3])
    return out + b"\x00\x00"


def prop7(pid, body):
    return bytes([pid]) + n7(len(body)) + body


def z7files(files, extra=b""):
    """files: list of (name, unix mode, has stream, is empty file)."""
    out = b"\x05" + n7(len(files))
    empties = [f for f in files if not f[2]]
    if empties:
        out += prop7(0x0E, bitvec([not f[2] for f in files]))
        out += prop7(0x0F, bitvec([f[3] for f in empties]))
    out += extra
    names = b"".join(f[0].encode("utf-16-le") + b"\0\0" for f in files)
    out += prop7(0x11, b"\x00" + names)
    out += prop7(0x14, b"\x01\x00" + struct.pack("<Q", 133444736000000000) * len(files))
    out += prop7(0x15, b"\x01\x00" + b"".join(
        struct.pack("<I", (f[1] << 16) | 0x8000 | (0x10 if f[1] & 0o40000 else 0x20)) for f in files))
    return out + b"\x00"


def z7wrap(body, header):
    start = struct.pack("<QQI", len(body), len(header), crc32(header))
    return b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<I", crc32(start)) + start + body + header


def z7(folders, files, encode=False, extra=b""):
    body = b"".join(p for f in folders for p in f[2])
    header = b"\x01"
    if folders:
        header += b"\x04" + z7streams(folders)
    header += z7files(files, extra) + b"\x00"
    if encode:
        packed = raw_lzma(header, LZMA1)
        enc = [(folder([C_LZMA]), [len(header)], [packed], [header])]
        header = b"\x17" + z7streams(enc, pos=len(body), subs=False)
        body += packed
    return z7wrap(body, header)


REG = 0o100644


@seed("7zip", "valid", "bcj-lzma-solid-encoded-header")
def _():
    raw = X86 + b"target.bin"
    p = raw_lzma(raw, {"id": lzma.FILTER_X86}, LZMA1)
    f = (folder([C_LZMA, C_BCJ], [(1, 0)]), [len(raw), len(raw)], [p], [X86, b"target.bin"])
    return z7([f], [("bin/code.bin", 0o100755, True, False), ("bin/link", 0o120777, True, False),
                    ("bin", 0o40755, False, False), ("empty", REG, False, True)], encode=True)


@seed("7zip", "valid", "ppmd7-folder")
def _():
    data = bytes(600)
    f = (folder([c_ppmd(6, 1 << 20)]), [600], [bytes(96)], [data])
    return z7([f], [("zeros.bin", REG, True, False)])


@seed("7zip", "valid", "delta-lzma2-filter-chain")
def _():
    raw = b"".join(struct.pack("<hh", i * 37, -i * 11) for i in range(120))
    p = raw_lzma(raw, {"id": lzma.FILTER_DELTA, "dist": 4}, LZMA2)
    f = (folder([C_LZMA2, coder(b"\x03", b"\x03")], [(1, 0)]), [len(raw)] * 2, [p], [raw])
    return z7([f], [("samples.raw", REG, True, False)])


@seed("7zip", "valid", "copy-deflate-bzip2-folders")
def _():
    fs = [
        (folder([C_COPY]), [12], [b"copied bytes"], [b"copied bytes"]),
        (folder([C_DEFLATE]), [len(TEXT)], [deflate(TEXT)], [TEXT[:100], TEXT[100:]]),
        (folder([C_BZIP2]), [len(TEXT)], [bz2.compress(TEXT)], [TEXT]),
    ]
    times = prop7(0x12, b"\x00" + bitvec([1, 0, 1, 0]) + b"\x00" + struct.pack("<QQ", 133444736000000000, 1))
    return z7(fs, [(n, REG, True, False) for n in ("copy", "deflate-1", "deflate-2", "bzip2")],
              extra=times)


@seed("7zip", "boundary", "nine-empty-entries-without-streams")
def _():
    files = [(f"e{i}", REG if i % 2 else 0o40755, False, bool(i % 2)) for i in range(8)]
    files.append(("", REG, False, True))
    anti = prop7(0x10, bitvec([0, 0, 0, 0, 1]))
    return z7([], files, extra=anti + prop7(0x19, b"") + prop7(0x19, bytes(1)))


@seed("7zip", "boundary", "ppmd-minimum-order-and-memory")
def _():
    data = bytes(257)
    f = (folder([c_ppmd(2, 1 << 11)]), [257], [bytes(64)], [data[:1], b"", data[1:]])
    g = (folder([c_ppmd(64, 1 << 16)]), [1], [bytes(16)], [b"\0"])
    return z7([f, g], [(n, REG, True, False) for n in ("one", "zero", "rest", "order-max")])


@seed("7zip", "semantic", "bcj2-folder-with-mismatched-sizes")
def _():
    main = X86
    call = struct.pack(">I", 64) * 4
    jump = struct.pack(">I", 32) * 2
    packs = [raw_lzma(main, LZMA1), raw_lzma(call, LZMA1), raw_lzma(jump, LZMA1), bytes(24)]
    fb = folder([C_LZMA, C_LZMA, C_LZMA, coder(b"\x03\x03\x01\x1b", nin=4)],
                [(3, 0), (4, 1), (5, 2)], [0, 1, 2, 6])
    f = (fb, [len(main), len(call), len(jump), len(main) + 40], packs, [main])
    return z7([f], [("bcj2.exe", 0o100755, True, False)])


@seed("7zip", "malformed", "bind-pair-index-out-of-range")
def _():
    p = raw_lzma(X86, {"id": lzma.FILTER_X86}, LZMA1)
    f = (folder([C_LZMA, C_BCJ], [(1, 9)]), [len(X86)] * 2, [p], [X86])
    return z7([f], [("cycle.bin", REG, True, False)])


@seed("7zip", "truncated", "lzma-stream-cut-with-intact-header")
def _():
    noise = b"".join(hashlib.sha256(bytes([i])).digest() for i in range(8))
    p = raw_lzma(noise + TEXT, LZMA1)
    f = (folder([C_LZMA]), [len(noise + TEXT)], [p[:len(p) // 2]], [noise, TEXT])
    return z7([f], [("a", REG, True, False), ("b", REG, True, False)])


@seed("7zip", "oversized", "terabyte-unpack-size")
def _():
    p = raw_lzma(X86, {"id": lzma.FILTER_X86}, LZMA1)
    f = (folder([C_LZMA, C_BCJ], [(1, 0)]), [1 << 40, 1 << 40], [p], [X86])
    return z7([f], [("huge.bin", REG, True, False)])


# --------------------------------------------------------------------------
# Shared LZ + Huffman encoder for RAR 3 and RAR 5
# --------------------------------------------------------------------------


class Bits:
    def __init__(self):
        self.v = 0
        self.n = 0

    def put(self, val, n):
        if n:
            self.v = (self.v << n) | (val & ((1 << n) - 1))
            self.n += n

    def data(self):
        pad = -self.n % 8
        return (self.v << pad).to_bytes((self.n + pad) // 8, "big")


SIZES3 = (299, 60, 17, 28)
SIZES5 = (306, 64, 16, 44)


def flat_lens(used, n):
    used = sorted(set(used))
    lens = [0] * n
    k = len(used)
    if k == 1:
        lens[used[0]] = 1
    elif k > 1:
        width = (k - 1).bit_length()
        short = (1 << width) - k
        for i, s in enumerate(used):
            lens[s] = width - 1 if i < short else width
    return lens


def canon(lens):
    code, out = 0, {}
    for width in range(1, 16):
        for s, x in enumerate(lens):
            if x == width:
                out[s] = (code, width)
                code += 1
        code <<= 1
    return out


def len_slot(n):
    if n < 8:
        return n, 0, 0
    lb = n.bit_length() - 3
    return 4 * (lb + 1) + ((n >> lb) & 3), n & ((1 << lb) - 1), lb


def lz_ops(tokens, v5):
    """Tokens: bytes | ('m', length, dist) | ('r', index, length) | ('l',) | ('ops', list)."""
    ops = []
    for t in tokens:
        if isinstance(t, bytes):
            ops += [(0, b) for b in t]
        elif t[0] == "ops":
            ops += t[1]
        elif t[0] == "l":
            ops.append((0, 257 if v5 else 258))
        elif t[0] == "r":
            s, x, nb = len_slot(t[2] - 2)
            ops += [(0, (258 if v5 else 259) + t[1]), (3, s), ("b", x, nb)]
        else:
            _, length, dist = t
            length -= (dist > 0x2000 if v5 else dist >= 0x2000)
            length -= (dist > 0x40000 if v5 else dist >= 0x40000)
            if v5:
                length -= dist > 0x100
            s, x, nb = len_slot(length - (2 if v5 else 3))
            ops += [(0, (262 if v5 else 271) + s), ("b", x, nb)]
            d = dist - 1
            if d < 4:
                ops.append((1, d))
                continue
            db = d.bit_length() - 2
            ops.append((1, 2 * (db + 1) + ((d >> db) & 1)))
            low = d & ((1 << db) - 1)
            if db >= 4:
                ops += [("b", low >> 4, db - 4), (2, low & 15)]
            else:
                ops.append(("b", low, db))
    return ops


def lz_expand(tokens, prefix=b""):
    out = bytearray(prefix)
    dists, last = [1, 1, 1, 1], 0
    for t in tokens:
        if isinstance(t, bytes):
            out += t
            continue
        if t[0] == "ops":
            continue
        if t[0] == "m":
            last = t[1]
            dists = [t[2]] + dists[:3]
        elif t[0] == "r":
            last = t[2]
            dists.insert(0, dists.pop(t[1]))
        for _ in range(last):
            out.append(out[-dists[0]])
    return bytes(out[len(prefix):])


def make_lens(ops, v5):
    return [flat_lens([o[1] for o in ops if o[0] == t], n)
            for t, n in enumerate(SIZES5 if v5 else SIZES3)]


def put_tables(w, lens):
    flat = sum(lens, [])
    seq, i = [], 0
    while i < len(flat):
        j = i
        while j < len(flat) and flat[j] == flat[i]:
            j += 1
        run = j - i
        if flat[i] == 0 and run >= 11:
            run = min(run, 138)
            seq.append((19, run - 11, 7))
        elif flat[i] == 0 and run >= 3:
            run = min(run, 10)
            seq.append((18, run - 3, 3))
        elif run >= 4:
            run = min(run, 11)
            seq += [(flat[i], 0, 0), (16, run - 4, 3)]
        else:
            run = 1
            seq.append((flat[i], 0, 0))
        i += run
    pre = flat_lens([s[0] for s in seq], 20)
    for x in pre:
        w.put(x, 4)
    codes = canon(pre)
    for s, x, nb in seq:
        w.put(*codes[s])
        w.put(x, nb)


def put_ops(w, ops, lens):
    codes = [canon(x) for x in lens]
    for o in ops:
        if o[0] == "b":
            w.put(o[1], o[2])
        else:
            w.put(*codes[o[0]][o[1]])


def undelta(raw, ch):
    out, pos = bytearray(len(raw)), 0
    for c in range(ch):
        prev = 0
        for i in range(c, len(raw), ch):
            prev = (prev - raw[pos]) & 255
            pos += 1
            out[i] = prev
    return bytes(out)


def une8(raw, start, e9=True):
    out, i = bytearray(raw), 0
    while i < len(raw) - 4:
        b = out[i]
        i += 1
        if b == 0xE8 or (e9 and b == 0xE9):
            addr = struct.unpack_from("<I", out, i)[0]
            off = start + i
            if addr & 0x80000000:
                if not (addr + off) & 0x80000000:
                    struct.pack_into("<I", out, i, (addr + 0x1000000) & 0xFFFFFFFF)
            elif addr < 0x1000000:
                struct.pack_into("<I", out, i, (addr - off) & 0xFFFFFFFF)
            i += 4
    return bytes(out)


def unarm(raw, start):
    out = bytearray(raw)
    for i in range(0, len(raw) - 3, 4):
        if out[i + 3] == 0xEB:
            v = int.from_bytes(out[i:i + 3], "little") - (start + i) // 4
            out[i:i + 3] = (v & 0xFFFFFF).to_bytes(3, "little")
    return bytes(out)


# --------------------------------------------------------------------------
# RAR 1.5 - 4
# --------------------------------------------------------------------------

R4SIG = b"Rar!\x1a\x07\x00"


def r4block(typ, flags, body, data=b""):
    head = struct.pack("<BHH", typ, flags, 7 + len(body)) + body
    return struct.pack("<H", crc32(head) & 0xFFFF) + head + data


R4MAIN = r4block(0x73, 0, bytes(6))
R4END = r4block(0x7B, 0x4000, b"")


def r4file(name, packed, plain=None, method=0x33, flags=0, attr=0o100644, host=3, ver=29,
           tail=b"", psize=None, usize=None, high=None, typ=0x74, crc=None):
    plain = packed if plain is None else plain
    body = struct.pack("<IIBIIBBHI", len(packed) if psize is None else psize,
                       len(plain) if usize is None else usize, host,
                       crc32(plain) if crc is None else crc, DOSTIME, ver, method, len(name), attr)
    if high is not None:
        flags |= 0x100
        body += struct.pack("<II", *high)
    return r4block(typ, flags | 0x8000, body + name + tail, packed)


R4EOF = ("ops", [(0, 256), ("b", 1, 2)])


def r3pack(tokens, main_lens=None):
    ops = lz_ops(list(tokens) + [R4EOF], False)
    lens = make_lens(ops, False)
    if main_lens:
        lens[0] = main_lens
    w = Bits()
    w.put(0, 2)
    put_tables(w, lens)
    put_ops(w, ops, lens)
    return w.data() + bytes(4)


def forge_program(length, crc):
    """Find bytes with the given CRC-32 whose first byte is the XOR of the rest."""
    def f(msg):
        x = 0
        for b in msg:
            x ^= b
        return crc32(bytes(msg)) | (x << 32)

    base = f(bytearray(length))
    basis = {}
    positions = list(range(7)) + list(range(16, 8 * length))
    for pos in positions:
        msg = bytearray(length)
        msg[pos // 8] = 1 << (pos % 8)
        vec, combo = f(msg) ^ base, 1 << pos
        while vec:
            top = vec.bit_length()
            if top not in basis:
                basis[top] = (vec, combo)
                break
            vec ^= basis[top][0]
            combo ^= basis[top][1]
        if len(basis) == 40:
            break
    want, sol = crc ^ base, 0
    while want:
        vec, combo = basis[want.bit_length()]
        want ^= vec
        sol ^= combo
    out = sol.to_bytes(length, "little")
    if f(out) != crc:
        raise ValueError("could not build filter program")
    return out


def vmnum(w, v):
    if v < 16:
        w.put(0, 2)
        w.put(v, 4)
    elif v < 256:
        w.put(1, 2)
        w.put(v, 8)
    elif v < 65536:
        w.put(2, 2)
        w.put(v, 16)
    else:
        w.put(3, 2)
        w.put(v, 32)


def r3filter(program, blocklen, reg0=None):
    w = Bits()
    vmnum(w, 0)
    vmnum(w, 0)
    vmnum(w, blocklen)
    flags = 0xA0
    if reg0 is not None:
        flags |= 0x10
        w.put(1, 7)
        vmnum(w, reg0)
    vmnum(w, len(program))
    for b in program:
        w.put(b, 8)
    code = w.data()
    ops = [(0, 257), ("b", flags | 6, 8), ("b", len(code) - 7, 8)]
    return ("ops", ops + [("b", b, 8) for b in code])


LZ_TOKENS = [b"abcdefgh, hello rar ", ("m", 12, 20), b"XYZ", ("m", 5, 3), ("m", 30, 40),
             b"!", ("r", 1, 6), ("l",), b"tail of the file", ("m", 9, 4), b".\n"]


@seed("rar", "valid", "stored-unicode-exttime-symlink-comment")
def _():
    # Encoded Unicode name: ASCII fallback, NUL, high byte, 2-bit opcodes.
    uname = b"nam_.txt\0" + b"\x04" + b"\xc6" + b"\x01" + b"\x36" + b"\x02"
    ext = struct.pack("<H", 0xBA90) + b"\x11\x22\x33" + struct.pack("<I", DOSTIME) + b"\x44\x55"
    ext += struct.pack("<I", DOSTIME) + b"\x66"
    return (R4SIG + R4MAIN
            + r4file(b"CMT", b"a comment", method=0x30, typ=0x7A, attr=0)
            + r4file(b"dir", b"", method=0x30, flags=0xE0, attr=0o40755)
            + r4file(uname, b"stored data", method=0x30, flags=0x1200, tail=ext)
            + r4file(b"dir/link", b"nam.txt", method=0x30, attr=0o120777)
            + r4file(b"win\\file.txt", b"dos", method=0x30, host=2, attr=0x20, ver=20)
            + R4END)


@seed("rar", "valid", "lz-huffman-matches")
def _():
    plain = lz_expand(LZ_TOKENS)
    return R4SIG + R4MAIN + r4file(b"lz.txt", r3pack(LZ_TOKENS), plain) + R4END


@seed("rar", "valid", "ppmd-variant-h-block")
def _():
    # Flag bits: PPMd block, new model of order 6, 1 MiB of memory.
    packed = bytes([0x80 | 0x20 | 5, 0]) + bytes(120)
    return R4SIG + R4MAIN + r4file(b"ppmd.bin", packed, bytes(500), method=0x35) + R4END


@seed("rar", "valid", "vm-delta-filter")
def _():
    raw = bytes((i * 7 + 3) % 11 for i in range(48))
    toks = [r3filter(forge_program(0x1D, 0x0E06077D), len(raw), 4), raw, b"after filter"]
    plain = undelta(raw, 4) + b"after filter"
    return R4SIG + R4MAIN + r4file(b"delta.raw", r3pack(toks), plain) + R4END


@seed("rar", "boundary", "vm-e8e9-filter-minimum-block")
def _():
    raw = b"\xe8\x10\x00\x00\x00"
    prog = forge_program(0x39, 0x3CD7E57E)
    toks = [r3filter(prog, 5), raw, b"plain end"]
    plain = une8(raw, 0) + b"plain end"
    return (R4SIG + R4MAIN + r4file(b"e8-5.bin", r3pack(toks), plain)
            + r4file(b"e8-4.bin", r3pack([r3filter(prog, 4), raw]), raw) + R4END)


@seed("rar", "boundary", "fifteen-bit-codes-and-large-header")
def _():
    syms = list(b"abcdefghijklmno") + [256]
    lens = [0] * 299
    for i, s in enumerate(syms):
        lens[s] = min(i + 1, 15)
    data = b"abcdefghijklmnoonmlkjihgfedcba"
    return (R4SIG + R4MAIN
            + r4file(b"zero", b"", method=0x30, high=(0, 0))
            + r4file(b"one", b"1", method=0x30, high=(0, 0))
            + r4file(b"deep-codes", r3pack([data], lens), data, high=(0, 0)) + R4END)


@seed("rar", "semantic", "ppmd-escape-switches-to-lz-tables")
def _():
    # The escape symbol is 0, so the decoded zeros mean "start a new table".
    packed = bytes([0x80 | 0x40 | 0x20 | 3, 0, 0]) + bytes(12) + r3pack(LZ_TOKENS)
    plain = lz_expand(LZ_TOKENS)
    return (R4SIG + r4block(0x73, 0x0008, bytes(6))
            + r4file(b"switch.bin", packed, plain, usize=4000, crc=0xDEADBEEF)
            + r4file(b"solid.txt", r3pack(LZ_TOKENS), plain, flags=0x10 | 0x01) + R4END)


@seed("rar", "malformed", "unicode-name-and-exttime-cut-short")
def _():
    uname = b"bad.txt\0" + b"\x04" + b"\xff\x85"
    return (R4SIG + R4MAIN
            + r4file(uname, b"first", method=0x30, flags=0x200)
            + r4file(b"time.txt", b"second", method=0x30, flags=0x1000, tail=b"\xff\xff\x01\x02")
            + r4file(b"method.txt", b"third", method=0x3F) + R4END)


@seed("rar", "truncated", "lz-stream-cut-after-tables")
def _():
    packed = r3pack(LZ_TOKENS)
    whole = R4SIG + R4MAIN + r4file(b"cut.txt", packed, lz_expand(LZ_TOKENS))
    return whole[:len(whole) - 22]


@seed("rar", "oversized", "large-flag-huge-sizes-lz")
def _():
    packed = r3pack(LZ_TOKENS[:-1] + [("m", 258, 1), ("m", 200, 60)])
    return (R4SIG + R4MAIN + r4file(b"huge.bin", packed, b"", high=(0x7FFFFFF, 0x7FFFFFFF),
                                    usize=0xFFFFFFFF, flags=0xC0) + R4END)


# --------------------------------------------------------------------------
# RAR 5
# --------------------------------------------------------------------------

R5SIG = b"Rar!\x1a\x07\x01\x00"


def vint(n):
    out = bytearray()
    while True:
        b = n & 127
        n >>= 7
        out.append(b | (128 if n else 0))
        if not n:
            return bytes(out)


def r5hdr(typ, body, extra=b"", data=None, flags=0, dsize=None):
    flags |= (1 if extra else 0) | (2 if data is not None else 0)
    h = vint(typ) + vint(flags)
    if extra:
        h += vint(len(extra))
    if data is not None:
        h += vint(len(data) if dsize is None else dsize)
    h += body + extra
    h = vint(len(h)) + h
    return struct.pack("<I", crc32(h)) + h + (data or b"")


def r5main(flags=0):
    return r5hdr(1, vint(flags))


R5END = r5hdr(5, vint(0))


def r5file(name, packed, plain=None, method=0, fflags=6, attr=0o100644, extra=b"", usize=None,
           dsize=None, solid=False, window=0, typ=2, crc=None):
    plain = packed if plain is None else plain
    body = vint(fflags) + vint(len(plain) if usize is None else usize) + vint(attr)
    if fflags & 2:
        body += struct.pack("<I", 1700000000)
    if fflags & 4:
        body += struct.pack("<I", crc32(plain) if crc is None else crc)
    body += vint((0x40 if solid else 0) | (method << 7) | (window << 10))
    body += vint(1) + vint(len(name)) + name
    return r5hdr(typ, body, extra, packed, dsize=dsize)


def r5rec(typ, body):
    b = vint(typ) + body
    return vint(len(b)) + b


def r5block(w, last=True, tables=True):
    data = w.data()
    k = max(1, (len(data).bit_length() + 7) // 8)
    size = len(data).to_bytes(k, "little")
    flags = ((w.n - 1) % 8) | ((k - 1) << 3) | (last << 6) | (tables << 7)
    check = 0x5A ^ flags
    for b in size:
        check ^= b
    return bytes([flags, check]) + size + data


def r5pack(tokens, main_lens=None):
    ops = lz_ops(tokens, True)
    lens = make_lens(ops, True)
    if main_lens:
        lens[0] = main_lens
    w = Bits()
    put_tables(w, lens)
    put_ops(w, ops, lens)
    return r5block(w)


def r5filter(typ, length, channels=1, start=0):
    ops = [(0, 256)]
    for v in (start, length):
        n = max(1, (v.bit_length() + 7) // 8)
        ops.append(("b", n - 1, 2))
        ops += [("b", b, 8) for b in v.to_bytes(n, "little")]
    ops.append(("b", typ, 3))
    if typ == 0:
        ops.append(("b", channels - 1, 5))
    return ("ops", ops)


def blake2sp(data):
    leaves = [hashlib.blake2s(digest_size=32, fanout=8, depth=2, node_offset=i, node_depth=0,
                              inner_size=32, last_node=(i == 7)) for i in range(8)]
    for i in range(0, len(data), 64):
        leaves[(i // 64) % 8].update(data[i:i + 64])
    root = hashlib.blake2s(digest_size=32, fanout=8, depth=2, node_offset=0, node_depth=1,
                           inner_size=32, last_node=True)
    for leaf in leaves:
        root.update(leaf.digest())
    return root.digest()


def r5redir(kind, target, flags=0):
    return r5rec(5, vint(kind) + vint(flags) + vint(len(target)) + target)


@seed("rar5", "valid", "stored-blake2sp-owner-links-service")
def _():
    extra = (r5rec(2, vint(0) + blake2sp(TEXT))
             + r5rec(3, vint(0x1F) + struct.pack("<IIIIII", 1700000000, 1700000001, 1700000002, 5, 6, 7))
             + r5rec(4, vint(0) + vint(3))
             + r5rec(6, vint(15) + vint(4) + b"user" + vint(5) + b"group" + vint(1000) + vint(100)))
    return (R5SIG + r5main()
            + r5file(b"CMT", b"a comment\0", typ=3, fflags=4, attr=0)
            + r5file(b"dir", b"", fflags=3, attr=0o40755)
            + r5file(b"dir/file.txt", TEXT, extra=extra)
            + r5file(b"dir/sym", b"", fflags=2, attr=0o120777, extra=r5redir(1, b"file.txt"))
            + r5file(b"dir/hard", b"", fflags=2, extra=r5redir(4, b"dir/file.txt"))
            + R5END)


@seed("rar5", "valid", "lz-huffman-matches")
def _():
    toks = LZ_TOKENS + [bytes(range(97, 123)) * 12, ("m", 40, 300), ("r", 2, 10)]
    return R5SIG + r5main() + r5file(b"lz.txt", r5pack(toks), lz_expand(toks), method=3) + R5END


@seed("rar5", "valid", "delta-e8e9-arm-filters")
def _():
    a = bytes((i * 5 + 1) % 9 for i in range(24))
    b = b"\x90\xe8\x40\x00\x00\x00\x90\xe9\x80\x00\x00\x00" + b"\x90" * 4
    c = b"\x20\x00\x00\xeb\x00\x00\xa0\xe1" * 3
    toks = [r5filter(0, len(a), 3), a, r5filter(2, len(b)), b, r5filter(3, len(c)), c, b"end"]
    p1 = len(a)
    p2 = p1 + len(b)
    plain = undelta(a, 3) + une8(b, p1) + unarm(c, p2) + b"end"
    return R5SIG + r5main() + r5file(b"filters.bin", r5pack(toks), plain, method=5) + R5END


@seed("rar5", "valid", "solid-files-and-reused-tables")
def _():
    t1 = [b"solid window text ", ("m", 10, 18), b"abc"]
    t2 = [b"text abc", ("m", 10, 18), b" window"]
    o1, o2 = lz_ops(t1, True), lz_ops(t2, True)
    lens = make_lens(o1 + o2, True)
    w1, w2 = Bits(), Bits()
    put_tables(w1, lens)
    put_ops(w1, o1, lens)
    put_ops(w2, o2, lens)
    first = lz_expand(t1 + t2)
    packed = r5block(w1, last=False) + r5block(w2, tables=False)
    t3 = [("m", 14, 30), b"second", ("m", 8, 25)]
    second = lz_expand(t3, first)
    return (R5SIG + r5main(4) + r5file(b"first", packed, first, method=3)
            + r5file(b"second", r5pack(t3), second, method=3, solid=True) + R5END)


@seed("rar5", "boundary", "filter-minimum-block-maximum-channels")
def _():
    a, b = b"\x01\x02\x03\x04", b"\xe8\x01\x00\x00\x00"
    toks = [r5filter(0, 4, 32), a, r5filter(1, 5), b, b"z"]
    plain = undelta(a, 32) + une8(b, 4, False) + b"z"
    bad = [r5filter(0, 3, 1), b"abc"]
    return (R5SIG + r5main() + r5file(b"min", r5pack(toks), plain, method=1)
            + r5file(b"below-min", r5pack(bad), b"abc", method=1) + R5END)


@seed("rar5", "boundary", "maximum-match-length-and-code-length")
def _():
    toks = [b"abcdefghijklmn", ("m", 4097, 1), b"a"]
    syms = list(b"abcdefghijklmn") + [262 + 43]
    lens = [0] * 306
    for i, s in enumerate(syms):
        lens[s] = i + 1
    lens[ord("z")] = 15
    return (R5SIG + r5main() + r5file(b"empty", b"", b"", method=0)
            + r5file(b"longest", r5pack(toks, lens), lz_expand(toks), method=5) + R5END)


@seed("rar5", "semantic", "filter-past-end-and-wrong-hash")
def _():
    toks = [r5filter(2, 4096, start=8), b"short file data", ("m", 6, 5)]
    plain = lz_expand(toks)
    extra = r5rec(2, vint(0) + bytes(32))
    return (R5SIG + r5main()
            + r5file(b"hash.txt", TEXT, extra=extra, crc=1)
            + r5file(b"dirlink", b"payload", extra=r5redir(1, b"hash.txt", 1), fflags=7)
            + r5file(b"past.bin", r5pack(toks), plain, method=2) + R5END)


@seed("rar5", "malformed", "extra-records-with-bad-lengths")
def _():
    over = vint(90) + vint(3) + vint(3) + b"\x01\x02"
    return (R5SIG + r5main()
            + r5file(b"unknown", b"a", extra=r5rec(77, b"??") + r5rec(7, b"sub"))
            + r5file(b"redir", b"", extra=r5rec(5, vint(9) + vint(0) + vint(0)))
            + r5file(b"owner", b"b", extra=r5rec(6, vint(1) + vint(250) + b"us"))
            + r5file(b"overrun", b"c", extra=over) + R5END)


@seed("rar5", "truncated", "compressed-block-cut")
def _():
    toks = LZ_TOKENS + [TEXT[:80]]
    whole = R5SIG + r5main() + r5file(b"cut.txt", r5pack(toks), lz_expand(toks), method=3)
    return whole[:-35]


@seed("rar5", "oversized", "huge-unpacked-and-packed-sizes")
def _():
    packed = r5pack(LZ_TOKENS)
    return (R5SIG + r5main()
            + r5file(b"big.bin", packed, b"", method=3, usize=2**62, fflags=2, window=3)
            + r5file(b"stored.bin", b"tiny", usize=2**61, dsize=2**61) + R5END)


# --------------------------------------------------------------------------
# xar
# --------------------------------------------------------------------------

XALG = {0: ("none", 0), 1: ("sha1", 20), 2: ("md5", 16)}


class Heap:
    def __init__(self, alg=1):
        self.alg = alg
        self.base = XALG[alg][1]
        self.data = b""

    def add(self, b):
        off = self.base + len(self.data)
        self.data += b
        return off

    def item(self, raw, payload=None, style="application/octet-stream", tag="data", attrs="",
             head="", size=None, length=None, offset=None, sums=True):
        payload = raw if payload is None else payload
        off = self.add(payload) if offset is None else offset
        name = "md5" if self.alg == 2 else "sha1"
        x = f"<{tag}{attrs}>{head}<length>{len(payload) if length is None else length}</length>"
        x += f"<offset>{off}</offset><size>{len(raw) if size is None else size}</size>"
        x += f'<encoding style="{style}"/>'
        if sums:
            x += f'<archived-checksum style="{name}">{hashlib.new(name, payload).hexdigest()}</archived-checksum>'
            x += f'<extracted-checksum style="{name}">{hashlib.new(name, raw).hexdigest()}</extracted-checksum>'
        return x + f"</{tag}>"

    def build(self, files, ctoc=None, utoc=None):
        name, size = XALG[self.alg]
        x = '<?xml version="1.0" encoding="UTF-8"?><xar><toc><creation-time>2023-11-14T22:13:20</creation-time>'
        if self.alg:
            x += f'<checksum style="{name}"><offset>0</offset><size>{size}</size></checksum>'
        toc = (x + files + "</toc></xar>").encode()
        z = zlib.compress(toc, 9)
        digest = hashlib.new(name, z).digest() if self.alg else b""
        head = struct.pack(">IHHQQI", 0x78617221, 28, 1, len(z) if ctoc is None else ctoc,
                           len(toc) if utoc is None else utoc, self.alg)
        return head + z + digest + self.data


META = ("<mode>0644</mode><uid>1000</uid><user>user</user><gid>100</gid><group>group</group>"
        "<atime>2023-11-14T22:13:20Z</atime><mtime>2023-11-14T22:13:20Z</mtime>"
        "<ctime>2023-11-14T22:13:20Z</ctime>")


def xfile(i, name, body, typ="file", tattr=""):
    return f'<file id="{i}"><name>{name}</name><type{tattr}>{typ}</type>{body}</file>'


@seed("xar", "valid", "gzip-data-with-extended-attribute")
def _():
    h = Heap()
    d = h.item(TEXT, zlib.compress(TEXT), "application/x-gzip")
    ea = h.item(b"attribute value", zlib.compress(b"attribute value"), "application/x-gzip",
                tag="ea", attrs=' id="0"', head="<name>user.note</name><fstype>ext3</fstype>")
    return h.build(xfile(1, "file.txt", META + d + ea + "<inode>42</inode><deviceno>7</deviceno>"))


@seed("xar", "valid", "bzip2-lzma-xz-data-md5")
def _():
    h = Heap(2)
    fs = xfile(1, "b.txt", META + h.item(TEXT, bz2.compress(TEXT), "application/x-bzip2"))
    fs += xfile(2, "l.txt", META + h.item(TEXT, lzma.compress(TEXT, format=lzma.FORMAT_ALONE),
                                          "application/x-lzma"))
    fs += xfile(3, "x.txt", META + h.item(TEXT, lzma.compress(TEXT), "application/x-xz"))
    return h.build(fs)


@seed("xar", "valid", "nested-directory-links-devices")
def _():
    h = Heap()
    inner = xfile(2, "orig", META + h.item(b"linked data"), "hardlink", ' link="original"')
    inner += xfile(3, "hard", META, "hardlink", ' link="2"')
    inner += xfile(4, "sym", META + '<link type="file">orig</link>', "symlink")
    inner += xfile(5, "null", META + "<device><major>1</major><minor>3</minor></device>",
                   "character special")
    inner += xfile(6, "disk", META + "<device><major>8</major><minor>0</minor></device>",
                   "block special")
    inner += xfile(7, "pipe", META, "fifo") + xfile(8, "sock", META, "socket")
    return h.build(xfile(1, "dir", META.replace("0644", "0755") + inner, "directory"))


@seed("xar", "valid", "file-flags-base64-name-unordered-heap")
def _():
    h = Heap(0)
    one, two = h.add(b"first in heap"), h.add(b"second in heap")
    flags = "<flags><UserNoDump/><UserImmutable/><UserAppend/><SystemArchived/></flags>"
    ext2 = "<ext2><NoDump/><Immutable/><SynchronousUpdates/><NoAtime/></ext2>"
    fs = xfile(1, "late", META + flags + h.item(b"second in heap", offset=two, sums=False))
    fs += ('<file id="2"><name enctype="base64">Y2Fmw6kudHh0</name><type>file</type>' + META + ext2
           + h.item(b"first in heap", offset=one, sums=False) + "</file>")
    return h.build(fs)


@seed("xar", "boundary", "deeply-nested-directories")
def _():
    h = Heap()
    body = xfile(200, "leaf", h.item(b"deep"))
    for i in range(128, 0, -1):
        body = xfile(i, "d", body, "directory")
    return h.build(body)


@seed("xar", "boundary", "zero-and-one-byte-heap-items")
def _():
    h = Heap(0)
    fs = xfile(1, "nodata", "<mode>0</mode>")
    fs += xfile(2, "zero", "<mode>07777</mode>" + h.item(b"", sums=False))
    fs += xfile(3, "zero-gz", h.item(b"", zlib.compress(b""), "application/x-gzip", sums=False))
    fs += xfile(4, "one", "<uid>4294967295</uid><gid>4294967296</gid>" + h.item(b"1", sums=False))
    fs += xfile(5, "", "<mtime>1970-01-01T00:00:00Z</mtime>" + h.item(b"e", sums=False))
    return h.build(fs)


@seed("xar", "semantic", "overlapping-items-and-wrong-sizes")
def _():
    h = Heap()
    z = zlib.compress(TEXT)
    off = h.add(z)
    gz = "application/x-gzip"
    fs = xfile(1, "full", META + h.item(TEXT, z, gz, offset=off))
    fs += xfile(2, "overlap", META + h.item(TEXT[:9], z[4:], "application/octet-stream", offset=off + 4))
    fs += xfile(3, "small-size", META + h.item(TEXT, z, gz, offset=off, size=10))
    fs += xfile(4, "self-link", META, "hardlink", ' link="4"')
    fs += xfile(5, "wrong-style", META + h.item(TEXT, z, "application/x-bzip2", offset=off))
    return h.build(fs)


@seed("xar", "malformed", "illegal-field-values-in-toc")
def _():
    h = Heap()
    d = h.item(b"data")
    fs = '<file id="x"><name enctype="base64">@@=Y2F</name><type>nonsense</type>'
    fs += "<mode>9z9</mode><uid>-5</uid><mtime>2023-99-99T77:88:99</mtime>"
    fs += "<unknown><deep><file/></deep></unknown>" + d.replace("octet-stream", "x-none") + "</file>"
    fs += xfile(2, "dup", "<data><offset>-1</offset><length>zz</length></data>" + d)
    fs += '<file id="3"><name>unclosed</name><data>'
    return h.build(fs)


@seed("xar", "truncated", "heap-cut-in-bzip2-data")
def _():
    h = Heap()
    b = bz2.compress(TEXT)
    fs = xfile(1, "ok", META + h.item(b"complete"))
    fs += xfile(2, "cut", META + h.item(TEXT, b, "application/x-bzip2"))
    return h.build(fs)[:-(len(b) // 2)]


@seed("xar", "oversized", "huge-item-length-and-offset")
def _():
    h = Heap()
    gz = "application/x-gzip"
    fs = xfile(1, "big", META + h.item(TEXT, zlib.compress(TEXT), gz, size=2**62, length=2**61))
    fs += xfile(2, "far", META + h.item(b"abc", offset=2**62))
    fs += xfile(3, "overflow", META + h.item(b"abc", size="99999999999999999999999"))
    return h.build(fs)


# --------------------------------------------------------------------------
# ISO 9660
# --------------------------------------------------------------------------

SEC = 2048


def b16(v):
    return struct.pack("<H", v) + struct.pack(">H", v)


def b32(v):
    return struct.pack("<I", v) + struct.pack(">I", v)


ISODATE = bytes([123, 11, 14, 22, 13, 20, 0])


def drec(name, loc, size, flags=0, susp=b"", extlen=0):
    r = bytes([extlen]) + b32(loc) + b32(size) + ISODATE + bytes([flags, 0, 0]) + b16(1)
    r += bytes([len(name)]) + name
    if len(name) % 2 == 0:
        r += b"\0"
    r += susp
    if len(r) % 2 == 0:
        r += b"\0"
    if len(r) + 1 > 255:
        raise ValueError("directory record too long")
    return bytes([len(r) + 1]) + r


def isodir(loc, parent, recs, susp=b"", psusp=b""):
    return drec(b"\0", loc, SEC, 2, susp) + drec(b"\1", parent, SEC, 2, psusp) + b"".join(recs)


def voldesc(typ, root, total, esc=b""):
    d = bytearray(SEC)
    d[0:7] = bytes([typ]) + b"CD001\x01"
    blank = "  ".encode("utf-16-be")[:2] if esc else b"  "
    d[8:72] = blank * 32
    label = "SEEDVOL".encode("utf-16-be") if esc else b"SEEDVOL"
    d[40:40 + len(label)] = label
    d[80:88] = b32(total)
    d[88:88 + len(esc)] = esc
    d[120:132] = b16(1) + b16(1) + b16(SEC)
    d[132:140] = b32(10)
    d[140:144] = struct.pack("<I", 19)
    d[148:152] = struct.pack(">I", 20)
    d[156:190] = drec(b"\0", root, SEC, 2)
    d[190:813] = b" " * 623
    for o in (813, 830, 847, 864):
        d[o:o + 17] = b"2023111422132000\0"
    d[881] = 1
    return bytes(d)


TERM = b"\xffCD001\x01"


def isoimg(sectors, total, svd=None, root=21):
    allsec = {16: voldesc(1, root, total), 17: svd or TERM, 18: TERM,
              19: b"\x01\x00" + struct.pack("<IH", root, 1) + b"\0\0",
              20: b"\x01\x00" + struct.pack(">IH", root, 1) + b"\0\0"}
    allsec.update(sectors)
    out = bytearray(total * SEC)
    for n, d in allsec.items():
        out[n * SEC:n * SEC + len(d)] = d
    return bytes(out[:total * SEC])


def su(sig, body, ver=1):
    return sig + bytes([4 + len(body), ver]) + body


SP = su(b"SP", b"\xbe\xef\0")


def px(mode, nlink=1, ino=None):
    return su(b"PX", b32(mode) + b32(nlink) + b32(1000) + b32(100) + (b"" if ino is None else b32(ino)))


def nm(name, flags=0):
    return su(b"NM", bytes([flags]) + name)


def ce(block, off, length):
    return su(b"CE", b32(block) + b32(off) + b32(length))


TF = su(b"TF", b"\x0e" + ISODATE * 3)
ER = su(b"ER", bytes([10, 10, 10, 1]) + b"RRIP_1991A" + b"ROCK RIDGE" + b"SEE SOURCE")
DIRPX = px(0o40755, 2)


def rockridge():
    sl = su(b"SL", b"\x00" + b"\x04\x00" + b"\x00\x03sub" + b"\x00\x08long.txt")
    cont = nm(b"-continued-name.txt") + TF
    recs = [
        drec(b"DEV.;1", 0, 0, 0, px(0o20644) + nm(b"null") + su(b"PN", b32(1) + b32(3))),
        drec(b"LINK.;1", 0, 0, 0, px(0o120777) + nm(b"link") + sl),
        drec(b"LONG.TXT;1", 24, 1500, 0, su(b"RR", b"\x89") + px(0o100644, 1, 77)
             + nm(b"long", 1) + ce(23, 100, len(cont))),
        drec(b"SUB", 22, SEC, 2, DIRPX + nm(b"sub") + TF),
    ]
    s = {21: isodir(21, 21, recs, SP + DIRPX + ce(23, 0, len(ER)), DIRPX),
         22: isodir(22, 21, [drec(b"A.;1", 24, 20, 0, px(0o100600) + nm(b"a"))], DIRPX, DIRPX),
         23: ER.ljust(100, b"\0") + cont,
         24: (TEXT * 6)[:1500]}
    return isoimg(s, 25)


@seed("iso9660", "valid", "rock-ridge-names-symlink-continuation")
def _():
    return rockridge()


@seed("iso9660", "valid", "joliet-unicode-tree")
def _():
    def u(s):
        return s.encode("utf-16-be")
    total = 26
    svd = voldesc(2, 22, total, b"%/E")
    s = {21: isodir(21, 21, [drec(b"FILE.TXT;1", 24, 270)]),
         22: isodir(22, 22, [drec(u("Long caf\u00e9 \u65e5\u672c.txt;1"), 24, 270),
                             drec(u("Folder"), 23, SEC, 2)]),
         23: isodir(23, 22, [drec(u("inner.txt"), 25, 11)]),
         24: TEXT, 25: b"joliet data"}
    return isoimg(s, total, svd=svd)


def zisofs(chunks, usize, log2=15):
    npt = len(chunks) + 1
    pos = 16 + 4 * npt
    ptrs, body = [pos], b""
    for c in chunks:
        z = zlib.compress(c, 9) if c else b""
        body += z
        ptrs.append(pos + len(body))
    return (b"\x37\xe4\x53\x96\xc9\xdb\xd6\x07" + struct.pack("<IBBH", usize, 4, log2, 0)
            + struct.pack(f"<{npt}I", *ptrs) + body)


def zf(usize, log2=15):
    return su(b"ZF", b"pz" + bytes([4, log2]) + b32(usize))


def zisoimg(files):
    recs, s = [], {}
    for i, (name, data, usize, log2) in enumerate(files):
        recs.append(drec(name.upper() + b".;1", 22 + i, len(data), 0,
                         px(0o100644) + nm(name) + zf(usize, log2)))
        s[22 + i] = data
    s[21] = isodir(21, 21, recs, SP + DIRPX, DIRPX)
    return isoimg(s, 22 + len(files))


@seed("iso9660", "valid", "zisofs-compressed-with-hole")
def _():
    block = (TEXT * 200)[:32768]
    tail = block[:4464]
    return zisoimg([(b"packed", zisofs([block, b"", tail], 70000), 70000, 15)])


@seed("iso9660", "valid", "multi-extent-shared-extent-eltorito")
def _():
    boot = b"\x00CD001\x01" + b"EL TORITO SPECIFICATION".ljust(64, b"\0") + struct.pack("<I", 25)
    recs = [drec(b"BIG.BIN;1", 22, SEC, 0x80), drec(b"BIG.BIN;1", 24, 100, 0),
            drec(b"HIDDEN.TXT;1", 23, 40, 1), drec(b"SAME.TXT;1", 23, 40, 0),
            drec(b"VERS.TXT;12", 23, 12, 0, extlen=0)]
    s = {21: isodir(21, 21, recs), 22: (TEXT * 8)[:SEC], 23: TEXT[:40], 24: TEXT[:100],
         25: b"\x01" + bytes(27) + b"\xaa\x55\x55\xaa"}
    return isoimg(s, 26, svd=boot)


@seed("iso9660", "boundary", "continuation-area-ends-at-block-end")
def _():
    part = nm(b"n" * 240, 1) + nm(b"m" * 15)
    recs = [
        drec(b"EDGE.;1", 24, SEC, 0, px(0o100644) + ce(23, SEC - len(part), len(part))),
        drec(b"EMPTY.;1", 0, 0, 0, px(0o100644) + nm(b"")),
        drec(b"ONEPAST.;1", 24, SEC + 1, 0, px(0o100644) + ce(23, SEC - len(part) + 1, len(part))),
    ]
    s = {21: isodir(21, 21, recs, SP + DIRPX, DIRPX),
         23: bytes(SEC - len(part)) + part, 24: (TEXT * 8)[:SEC]}
    return isoimg(s, 25)


@seed("iso9660", "boundary", "zisofs-exact-block-multiples")
def _():
    block = (TEXT * 200)[:32768]
    return zisoimg([
        (b"exact", zisofs([block], 32768), 32768, 15),
        (b"plusone", zisofs([block, b"Z"], 32769), 32769, 15),
        (b"zero", zisofs([], 0), 0, 15),
        (b"shift17", zisofs([block], 32768, 17), 32768, 17),
    ])


@seed("iso9660", "semantic", "relocated-directory-loop")
def _():
    cl = su(b"CL", b32(22))
    recs = [drec(b"RR_MOVED", 23, SEC, 2, DIRPX + nm(b"rr_moved")),
            drec(b"A", 22, SEC, 2, DIRPX + nm(b"a"))]
    s = {21: isodir(21, 21, recs, SP + DIRPX, DIRPX),
         22: isodir(22, 21, [drec(b"LOOP.;1", 24, 0, 0, px(0o40755) + nm(b"loop") + cl),
                             drec(b"DEEP.;1", 24, 0, 0, px(0o40755) + nm(b"deep")
                                  + su(b"CL", b32(24)))], DIRPX, DIRPX),
         23: isodir(23, 21, [drec(b"DEEP", 24, SEC, 2, DIRPX + nm(b"deep") + su(b"RE", b""))],
                    DIRPX, DIRPX),
         24: isodir(24, 23, [drec(b"F.;1", 25, 9, 0, px(0o100644) + nm(b"f"))],
                    DIRPX, DIRPX + su(b"PL", b32(21))),
         25: b"file data"}
    return isoimg(s, 26)


@seed("iso9660", "malformed", "bad-susp-entries-and-record-lengths")
def _():
    sl = su(b"SL", b"\x00" + b"\x00\x7fab" + b"\x40\x01")
    recs = [
        drec(b"SHORT.;1", 22, 5, 0, px(0o100644) + b"NM\x02\x01" + nm(b"x")),
        drec(b"SLBAD.;1", 22, 5, 0, px(0o120777) + sl),
        drec(b"TFBAD.;1", 22, 5, 0, su(b"TF", b"\xff\x01\x02")),
        drec(b"PXBAD.;1", 22, 5, 0, su(b"PX", b"\x01\x02\x03") + b"NM\xf0\x01"),
        drec(b"ZFBAD.;1", 22, 5, 0, su(b"ZF", b"zz\x00\xff" + b32(5))),
        b"\x21" + bytes(32),
    ]
    return isoimg({21: isodir(21, 21, recs, SP + DIRPX, DIRPX), 22: b"hello"}, 24)


@seed("iso9660", "truncated", "rock-ridge-file-data-cut")
def _():
    return rockridge()[:24 * SEC + 700]


@seed("iso9660", "oversized", "zisofs-and-extents-beyond-volume")
def _():
    z = zisofs([TEXT], 0xFFFFFFFF)
    recs = [
        drec(b"ZBIG.;1", 22, 0x7FFFFFFF, 0, px(0o100644) + nm(b"zbig") + zf(0xFFFFFFFF)),
        drec(b"FAR.;1", 0xFFFFFFF0, 0xFFFFFFFF, 0, px(0o100644) + nm(b"far")),
        drec(b"LONG.;1", 23, 0xFFFFFFFF, 0, px(0o100644) + nm(b"long") + ce(23, 0, 0xFFFFFFFF)),
    ]
    return isoimg({21: isodir(21, 21, recs, SP + DIRPX, DIRPX), 22: z, 23: TEXT}, 24)


# --------------------------------------------------------------------------


def main():
    if len(sys.argv) != 2:
        print("usage: gen_seeds.py OUTPUT_DIRECTORY", file=sys.stderr)
        return 2
    outdir = sys.argv[1]
    written = failed = 0
    for name, fn in SEEDS:
        try:
            data = fn()
            if not data or len(data) >= 65536:
                raise ValueError(f"unexpected seed size {len(data)}")
            with open(os.path.join(outdir, name), "wb") as fh:
                fh.write(data)
            written += 1
        except Exception as exc:
            failed += 1
            print(f"{name}: {type(exc).__name__}: {exc}", file=sys.stderr)
    print(f"{written} seeds written, {failed} failed")
    return 0 if written else 1


if __name__ == "__main__":
    sys.exit(main())
```