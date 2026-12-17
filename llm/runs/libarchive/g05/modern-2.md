```python
#!/usr/bin/env python3
"""Generate deterministic libarchive fuzzing seeds: <prog> <existing-empty-dir>."""
import bz2
import hashlib
import hmac
import itertools
import lzma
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


def le16(v):
    return struct.pack('<H', v & 0xFFFF)


def le32(v):
    return struct.pack('<I', v & 0xFFFFFFFF)


def le64(v):
    return struct.pack('<Q', v & 0xFFFFFFFFFFFFFFFF)


def be32(v):
    return struct.pack('>I', v & 0xFFFFFFFF)


def crc(b):
    return zlib.crc32(b) & 0xFFFFFFFF


TEXT = (b'The quick brown fox jumps over the lazy dog. '
        b'Pack my box with five dozen liquor jugs.\n') * 4
DOS = 0x58215A3C
LZMA1 = [{'id': lzma.FILTER_LZMA1, 'dict_size': 1 << 16, 'lc': 3, 'lp': 0, 'pb': 2}]
LZMA2 = {'id': lzma.FILTER_LZMA2, 'dict_size': 1 << 16}
PROPS1 = b'\x5d' + le32(1 << 16)


def deflate(b):
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(b) + c.flush()


def raw_lzma(b, filters):
    return lzma.compress(b, format=lzma.FORMAT_RAW, filters=filters)


def call_encode(d, base, ops=(0xE8,)):
    """Relative to absolute conversion of x86 calls."""
    d = bytearray(d)
    i = 0
    while i + 5 <= len(d):
        if d[i] in ops:
            v = struct.unpack_from('<I', d, i + 1)[0]
            struct.pack_into('<I', d, i + 1, (v + base + i + 1) & 0xFFFFFFFF)
            i += 5
        else:
            i += 1
    return bytes(d)


def arm_encode(d, base):
    """Relative to absolute conversion of ARM BL; base is in bytes."""
    d = bytearray(d)
    for i in range(0, len(d) - 3, 4):
        if d[i + 3] == 0xEB:
            v = int.from_bytes(d[i:i + 3], 'little') + (base + i) // 4
            d[i:i + 3] = (v & 0xFFFFFF).to_bytes(3, 'little')
    return bytes(d)


def delta_encode(d, channels):
    out = bytearray()
    for c in range(channels):
        prev = 0
        for i in range(c, len(d), channels):
            out.append((prev - d[i]) & 0xFF)
            prev = d[i]
    return bytes(out)


X86 = (b'\x55\x89\xe5\x90\xe8\x10\x00\x00\x00\x90\x90\x31\xc0'
       b'\xe8\x20\x00\x00\x00\x90\x90\x90\x90\x5d\xc3' + b'\x90' * 24)
ARM = (b'\x00\x48\x2d\xe9' + b'\x10\x00\x00\xeb' + b'\x00\x00\xa0\xe1'
       + b'\x20\x00\x00\xeb' + b'\x00\x88\xbd\xe8') * 3


# --------------------------------------------------------------------- ZIP

def xf(tag, data):
    return le16(tag) + le16(len(data)) + data


def zent(name, data=b'', method=0, comp=None, **kw):
    if comp is None:
        comp = deflate(data) if method == 8 else data
    e = dict(name=name, method=method, comp=comp, flags=0, crc=crc(data),
             usize=len(data), csize=len(comp), lextra=b'', cextra=b'',
             dd=0, attr=0o100644 << 16, ver=20, comment=b'')
    e.update(kw)
    return e


def zip_build(entries, z64=False, comment=b'', eocd=True, count=None):
    out = bytearray()
    cd = bytearray()
    for e in entries:
        off = len(out)
        fl = e['flags'] | (8 if e['dd'] else 0)
        lc, ls, lu = (0, 0, 0) if e['dd'] else (e['crc'], e['csize'], e['usize'])
        out += (b'PK\3\4' + le16(e['ver']) + le16(fl)
                + le16(e.get('lmethod', e['method'])) + le32(DOS) + le32(lc)
                + le32(e.get('lcsize', ls)) + le32(e.get('lusize', lu))
                + le16(len(e['name'])) + le16(len(e['lextra']))
                + e['name'] + e['lextra'] + e['comp'])
        if e['dd']:
            f = le64 if e['dd'] == 8 else le32
            out += b'PK\7\x08' + le32(e['crc']) + f(e['csize']) + f(e['usize'])
        cd += (b'PK\1\2' + le16(0x0300 | 45) + le16(e['ver']) + le16(fl)
               + le16(e['method']) + le32(DOS) + le32(e['crc'])
               + le32(e.get('ccsize', e['csize'])) + le32(e.get('cusize', e['usize']))
               + le16(len(e['name'])) + le16(len(e['cextra']))
               + le16(len(e['comment'])) + le16(0) + le16(0) + le32(e['attr'])
               + le32(e.get('off', off)) + e['name'] + e['cextra'] + e['comment'])
    cdoff = len(out)
    out += cd
    if not eocd:
        return bytes(out)
    n = len(entries) if count is None else count
    if z64:
        pos = len(out)
        out += (b'PK\6\6' + le64(44) + le16(45) + le16(45) + le32(0) + le32(0)
                + le64(n) + le64(n) + le64(len(cd)) + le64(cdoff))
        out += b'PK\6\7' + le32(0) + le64(pos) + le32(1)
        out += (b'PK\5\6' + le16(0) * 2 + le16(0xFFFF) * 2
                + le32(0xFFFFFFFF) * 2 + le16(len(comment)) + comment)
    else:
        out += (b'PK\5\6' + le16(0) * 2 + le16(n) * 2 + le32(len(cd))
                + le32(cdoff) + le16(len(comment)) + comment)
    return bytes(out)


def zip_lzma(data):
    return b'\x09\x04\x05\x00' + PROPS1 + raw_lzma(data, LZMA1)


def zipcrypto(data, password, check):
    tab = CRCTAB
    k = [0x12345678, 0x23456789, 0x34567890]

    def upd(c):
        k[0] = (k[0] >> 8) ^ tab[(k[0] ^ c) & 255]
        k[1] = ((k[1] + (k[0] & 255)) * 134775813 + 1) & 0xFFFFFFFF
        k[2] = (k[2] >> 8) ^ tab[(k[2] ^ (k[1] >> 24)) & 255]

    for c in password:
        upd(c)
    out = bytearray()
    for c in bytes(range(11)) + bytes([check]) + data:
        t = (k[2] | 2) & 0xFFFF
        out.append(c ^ (((t * (t ^ 1)) >> 8) & 255))
        upd(c)
    return bytes(out)


def make_crctab():
    tab = []
    for i in range(256):
        for _ in range(8):
            i = (i >> 1) ^ (0xEDB88320 if i & 1 else 0)
        tab.append(i)
    return tab


CRCTAB = make_crctab()


def make_sbox():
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


def aes_ctr(key, data):
    """AES-CTR with the little-endian counter WinZip uses, starting at 1."""
    sb = make_sbox()
    nk = len(key) // 4
    rounds = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rc = 1
    for i in range(nk, 4 * (rounds + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = [sb[x] for x in t[1:] + t[:1]]
            t[0] ^= rc
            rc = ((rc << 1) ^ (0x11B if rc & 0x80 else 0)) & 255
        elif nk > 6 and i % nk == 4:
            t = [sb[x] for x in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    rk = [sum(w[4 * r:4 * r + 4], []) for r in range(rounds + 1)]

    def x2(a):
        return ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 255

    def block(b):
        s = [a ^ k for a, k in zip(b, rk[0])]
        for r in range(1, rounds + 1):
            s = [sb[s[(i + 4 * (i % 4)) % 16]] for i in range(16)]
            if r != rounds:
                m = []
                for c in range(0, 16, 4):
                    a = s[c:c + 4]
                    x = a[0] ^ a[1] ^ a[2] ^ a[3]
                    m += [a[j] ^ x ^ x2(a[j] ^ a[(j + 1) % 4]) for j in range(4)]
                s = m
            s = [a ^ k for a, k in zip(s, rk[r])]
        return s

    out = bytearray()
    for n in range(0, len(data), 16):
        ks = block((n // 16 + 1).to_bytes(16, 'little'))
        out += bytes(a ^ b for a, b in zip(data[n:n + 16], ks))
    return bytes(out)


def winzip_aes(data, strength):
    klen = 8 * (strength + 1)
    salt = bytes(range(1, 4 * (strength + 1) + 1))
    k = hashlib.pbkdf2_hmac('sha1', b'secret', salt, 1000, 2 * klen + 2)
    enc = aes_ctr(k[:klen], data)
    mac = hmac.new(k[klen:2 * klen], enc, 'sha1').digest()[:10]
    return salt + k[2 * klen:] + enc + mac


def aes_extra(strength, method, version=2, vendor=b'AE'):
    return xf(0x9901, le16(version) + vendor + bytes([strength]) + le16(method))


@seed('zip.valid__zip64-descriptor-unix-extras')
def _():
    d = deflate(TEXT)
    ut = xf(0x5455, b'\x07' + le32(1700000000) + le32(1700000001) + le32(1700000002))
    utc = xf(0x5455, b'\x07' + le32(1700000000))
    ux = xf(0x7875, b'\x01\x04' + le32(1000) + b'\x04' + le32(1000))
    up = xf(0x7075, b'\x01' + le32(crc(b'name.txt')) + 'n\u00e4me.txt'.encode())
    z = xf(1, le64(len(TEXT)) + le64(len(d)))
    return zip_build([
        zent(b'name.txt', TEXT, 8, d, dd=8, ver=45,
             lextra=xf(1, le64(0) * 2) + ut + ux + up, cextra=z + utc + ux + up,
             lcsize=0xFFFFFFFF, lusize=0xFFFFFFFF,
             ccsize=0xFFFFFFFF, cusize=0xFFFFFFFF),
        zent(b'dir/', attr=(0o40755 << 16) | 0x10),
        zent(b'dir/link', b'../name.txt', attr=0o120777 << 16),
    ], z64=True)


@seed('zip.valid__bzip2-lzma-xz-methods')
def _():
    return zip_build([
        zent(b'a.bz2', TEXT, 12, bz2.compress(TEXT), ver=46),
        zent(b'b.lzma', TEXT, 14, zip_lzma(TEXT), flags=2, ver=63),
        zent(b'c.xz', TEXT, 95, lzma.compress(TEXT), ver=63),
    ])


@seed('zip.valid__pkware-and-winzip-aes')
def _():
    d = TEXT[:90]
    c = deflate(d)
    return zip_build([
        zent(b'trad.txt', d, 8, zipcrypto(c, b'secret', crc(d) >> 24), flags=1),
        zent(b'aes256.txt', d, 99, winzip_aes(c, 3), flags=1, crc=0, ver=51,
             lextra=aes_extra(3, 8), cextra=aes_extra(3, 8)),
        zent(b'aes128.bin', d, 99, winzip_aes(d, 1), flags=1, crc=0, ver=51,
             lextra=aes_extra(1, 0), cextra=aes_extra(1, 0)),
    ])


@seed('zip.valid__streaming-no-eocd-attr-extra')
def _():
    def la(mode):
        return xf(0x6C78, b'\x07' + le16(0x031E) + le16(0) + le32(mode << 16))
    return zip_build([
        zent(b'stream.txt', TEXT, 8, dd=4, lextra=la(0o100600)),
        zent(b'sym', b'stream.txt', lextra=la(0o120777)),
        zent(b'old-unix', b'abc', 0,
             lextra=xf(0x5855, le32(1) + le32(2) + le16(3) + le16(4))
             + xf(0x7855, le16(5) + le16(6))),
    ], eocd=False)


@seed('zip.boundary__zip64-sentinels-empty-name')
def _():
    z = xf(1, le64(1) + le64(1) + le64(0))
    e = [zent(b'', b'x', lextra=z, cextra=z, ver=45, lcsize=0xFFFFFFFF,
              lusize=0xFFFFFFFF, ccsize=0xFFFFFFFF, cusize=0xFFFFFFFF,
              off=0xFFFFFFFF),
         zent(b'zero', b'', 8, deflate(b'')),
         zent(b'n' * 1024, b'', lusize=0xFFFFFFFE)]
    return zip_build(e, z64=True)


@seed('zip.boundary__eocd-at-search-window-edge')
def _():
    return zip_build([zent(b'a', b'hello', 8)], comment=b'c' * (16384 - 22))


@seed('zip.semantic__ppmd8-local-central-conflict')
def _():
    # order 8, 1 MiB, restore method 0; the range-coded data is arbitrary
    hdr = le16((8 - 1) | (0 << 4) | (0 << 12))
    body = b'\x00\x00\x00\x00' + bytes((i * 37 + 11) & 255 for i in range(120))
    return zip_build([
        zent(b'p.ppmd', TEXT, 98, hdr + body, crc=0x12345678, ver=63),
        zent(b'conflict', TEXT, 8, lmethod=0, lusize=5, crc=1),
        zent(b'overlap', TEXT, 8, off=0),
    ])


@seed('zip.malformed__bad-lzma-props-aes-vendor-extra')
def _():
    bad = b'\x09\x04\x06\x00' + PROPS1 + raw_lzma(TEXT, LZMA1)
    ex = aes_extra(7, 8, 9, b'XX')
    return zip_build([
        zent(b'lz', TEXT, 14, bad, flags=2),
        zent(b'aes', b'q' * 40, 99, flags=1, lextra=ex, cextra=ex),
        zent(b'extra', b'data', lextra=le16(0x5455) + le16(500) + b'\x07',
             cextra=le16(1) + le16(3) + b'abc'),
    ])


@seed('zip.truncated__second-deflate-stream-cut')
def _():
    a = zip_build([zent(b'one', TEXT, 8, dd=4)], eocd=False)
    a = a[:a.index(b'PK\1\2')]
    b = zip_build([zent(b'two', TEXT, 8, dd=4)], eocd=False)
    return a + b[:30 + 3 + len(deflate(TEXT)) // 2]


@seed('zip.oversized__zip64-huge-sizes-and-count')
def _():
    z = xf(1, le64(1 << 62) + le64((1 << 62) - 1))
    kw = dict(lextra=z, cextra=z, ver=45, lcsize=0xFFFFFFFF, lusize=0xFFFFFFFF,
              ccsize=0xFFFFFFFF, cusize=0xFFFFFFFF)
    return zip_build([zent(b'big.bz2', TEXT, 12, bz2.compress(TEXT), **kw),
                      zent(b'big.raw', TEXT, 0, **kw)], count=0xFFFE)


# ---------------------------------------------------------------------- 7z

def n7(v):
    if v < 0x80:
        return bytes([v])
    for i in range(1, 8):
        if v < 1 << (7 * (i + 1)):
            first = ((0xFF00 >> i) & 0xFF) | (v >> (8 * i))
            return bytes([first]) + (v & ((1 << (8 * i)) - 1)).to_bytes(i, 'little')
    return b'\xff' + le64(v)


def coder(cid, props=b'', nin=1, nout=1):
    cplx = nin != 1 or nout != 1
    r = bytes([len(cid) | (0x10 if cplx else 0) | (0x20 if props else 0)]) + cid
    if cplx:
        r += n7(nin) + n7(nout)
    if props:
        r += n7(len(props)) + props
    return r


C_COPY = coder(b'\x00')
C_LZMA = coder(b'\x03\x01\x01', PROPS1)
C_LZMA2 = coder(b'\x21', b'\x08')
C_DEFLATE = coder(b'\x04\x01\x08')
C_BZ2 = coder(b'\x04\x02\x02')
C_X86 = coder(b'\x03\x03\x01\x03')
C_ARM = coder(b'\x03\x03\x05\x01')


def c_ppmd(order, mem):
    return coder(b'\x03\x04\x01', bytes([order]) + le32(mem))


def folder(coders, sizes, binds=None, packed=None, fcrc=None):
    if binds is None:
        binds = [(i + 1, i) for i in range(len(coders) - 1)]
    b = n7(len(coders)) + b''.join(coders)
    for i, o in binds:
        b += n7(i) + n7(o)
    for p in packed or []:
        b += n7(p)
    return dict(raw=b, sizes=sizes, crc=fcrc)


def streams7(packsizes, folders, subs=None):
    b = b'\x06' + n7(0) + n7(len(packsizes)) + b'\x09'
    b += b''.join(n7(p) for p in packsizes) + b'\x00'
    b += b'\x07\x0b' + n7(len(folders)) + b'\x00'
    b += b''.join(f['raw'] for f in folders) + b'\x0c'
    b += b''.join(n7(s) for f in folders for s in f['sizes'])
    if all(f['crc'] is not None for f in folders):
        b += b'\x0a\x01' + b''.join(le32(f['crc']) for f in folders)
    b += b'\x00'
    if subs is not None:
        b += b'\x08\x0d' + b''.join(n7(len(s)) for s in subs)
        sz = b''.join(n7(x[0]) for s in subs for x in s[:-1])
        if sz:
            b += b'\x09' + sz
        cs = [x[1] for s in subs for x in s]
        if cs:
            b += b'\x0a\x01' + b''.join(le32(c) for c in cs)
        b += b'\x00'
    return b + b'\x00'


def bits7(flags):
    out = bytearray((len(flags) + 7) // 8)
    for i, f in enumerate(flags):
        if f:
            out[i // 8] |= 0x80 >> (i % 8)
    return bytes(out)


def files7(files, times=False):
    """files: (name, kind, mode); kind is data, empty, dir or anti."""
    b = b'\x05' + n7(len(files))

    def prop(t, d):
        return bytes([t]) + n7(len(d)) + d
    kinds = [f[1] for f in files]
    nos = [k for k in kinds if k != 'data']
    if nos:
        b += prop(0x0E, bits7([k != 'data' for k in kinds]))
        b += prop(0x0F, bits7([k in ('empty', 'anti') for k in nos]))
        if 'anti' in nos:
            b += prop(0x10, bits7([k == 'anti' for k in nos]))
    b += prop(0x11, b'\0' + b''.join(f[0].encode('utf-16-le') + b'\0\0' for f in files))
    if times:
        b += prop(0x19, b'\0\0\0')
        ft = le64(133500000000000000)
        for t in (0x12, 0x13):
            b += prop(t, b'\x01\x00' + ft * len(files))
        flags = [i % 2 == 0 for i in range(len(files))]
        b += prop(0x14, b'\x00' + bits7(flags) + b'\x00' + ft * sum(flags))
    b += prop(0x15, b'\x01\x00' + b''.join(
        le32((f[2] << 16) | 0x8000 | (0x10 if f[1] == 'dir' else 0)) for f in files))
    return b + b'\x00'


def build7(packs, header, encode=False):
    data = b''.join(packs)
    if encode:
        c = raw_lzma(header, LZMA1)
        si = streams7([len(c)], [folder([C_LZMA], [len(header)], fcrc=crc(header))])
        # the packed header follows the packed file data
        si = b'\x06' + n7(len(data)) + si[2:]
        data += c
        header = b'\x17' + si
    start = le64(len(data)) + le64(len(header)) + le32(crc(header))
    return b'7z\xbc\xaf\x27\x1c\x00\x04' + le32(crc(start)) + start + data + header


def arc7(packs, folders, subs, files, times=False, encode=False, sizes=None):
    h = (b'\x01\x04' + streams7(sizes or [len(p) for p in packs], folders, subs)
         + files7(files, times) + b'\x00')
    return build7(packs, h, encode)


def one(d):
    return [(len(d), crc(d))]


@seed('7zip.valid__encoded-header-lzma2-bcj-substreams')
def _():
    plain = X86 + TEXT
    c = raw_lzma(plain, [{'id': lzma.FILTER_X86}, LZMA2])
    f = folder([C_LZMA2, C_X86], [len(plain)] * 2)
    parts = [X86, TEXT[:100], TEXT[100:]]
    return arc7([c], [f], [[(len(p), crc(p)) for p in parts]],
                [('dir', 'dir', 0o40755), ('dir/code.bin', 'data', 0o100755),
                 ('empty', 'empty', 0o100644), ('t1', 'data', 0o100644),
                 ('t2\u20ac', 'data', 0o100600), ('gone', 'anti', 0o100644)],
                times=True, encode=True)


@seed('7zip.valid__ppmd-deflate-bzip2-folders')
def _():
    # An all-zero range-coder stream always selects the first symbol (0).
    z = bytes(300)
    packs = [bytes(5 + 64), deflate(TEXT), bz2.compress(TEXT)]
    return arc7(packs, [folder([c_ppmd(6, 1 << 16)], [300]),
                        folder([C_DEFLATE], [len(TEXT)]),
                        folder([C_BZ2], [len(TEXT)])],
                [one(z), one(TEXT), one(TEXT)],
                [('zeros.ppmd', 'data', 0o100644), ('d', 'data', 0o100644),
                 ('b', 'data', 0o100644)])


@seed('7zip.valid__bcj2-four-pack-streams')
def _():
    # All streams are identical, so every stream assignment gives this output.
    s = (b'\x55\x00\x00\x00\x00\xe8\x01\x02\x03\x04\x0f\x84\x05\x06\x07\x08'
         b'\x90\xe9\x11\x12\x13\x14\x90\x90\xc3\x90\x90\x90')
    f = folder([C_COPY, coder(b'\x03\x03\x01\x1b', b'', 4, 1)], [len(s)] * 2,
               binds=[(1, 0)], packed=[0, 2, 3, 4])
    return arc7([s] * 4, [f], [one(s)], [('bcj2.exe', 'data', 0o100755)])


@seed('7zip.valid__delta-arm-x86-filter-chains')
def _():
    p1 = raw_lzma(TEXT, [{'id': lzma.FILTER_DELTA, 'dist': 4}, LZMA2])
    p2 = arm_encode(ARM, 8)
    p3 = deflate(call_encode(X86, 4))
    p4 = raw_lzma(TEXT, LZMA1)
    n = len(TEXT)
    return arc7([p1, p2, p3, p4],
                [folder([C_LZMA2, coder(b'\x03', b'\x03')], [n, n]),
                 folder([C_COPY, C_ARM], [len(ARM)] * 2),
                 folder([C_DEFLATE, C_X86], [len(X86)] * 2),
                 folder([C_LZMA], [n])],
                [one(TEXT), one(ARM), one(X86), one(TEXT)],
                [(x, 'data', 0o100644) for x in ('delta', 'arm', 'x86', 'lzma1')])


@seed('7zip.boundary__ppmd-min-and-max-order')
def _():
    z = bytes(129)
    p = bytes(5 + 64)
    return arc7([p, p, p], [folder([c_ppmd(2, 1 << 11)], [129]),
                            folder([c_ppmd(64, 1 << 20)], [129]),
                            folder([c_ppmd(65, 1 << 11)], [129])],
                [one(z)] * 3,
                [(x, 'data', 0o100644) for x in ('min', 'max', 'over')])


@seed('7zip.boundary__128-files-zero-and-one-byte')
def _():
    d = bytes(range(64))
    files = []
    for i in range(64):
        files += [('%d' % i, 'data', 0o100644), ('e%d' % i, 'empty', 0o100644)]
    return arc7([d], [folder([C_COPY], [64])],
                [[(1, crc(d[i:i + 1])) for i in range(64)]], files)


@seed('7zip.semantic__substreams-exceed-folder')
def _():
    n = len(TEXT)
    c = deflate(TEXT)
    return arc7([c], [folder([C_DEFLATE], [n])],
                [[(n - 1, 1), (n - 1, 2), (7, 3)]],
                [('a', 'data', 0o100644), ('b', 'data', 0o40755),
                 ('c', 'data', 0o120777), ('d', 'data', 0o100644)])


@seed('7zip.malformed__bind-pair-self-loop')
def _():
    c = raw_lzma(X86, [LZMA2])
    f = folder([C_LZMA2, C_X86], [len(X86)] * 2, binds=[(0, 0)])
    return arc7([c], [f], [one(X86)], [('loop', 'data', 0o100644)])


@seed('7zip.truncated__lzma2-data-cut-header-kept')
def _():
    d = bytes((i * i * 7 + i // 3) & 255 for i in range(900))
    c = raw_lzma(d, [LZMA2])
    c = c[:len(c) // 2]
    return arc7([c], [folder([C_LZMA2], [900])], [[(450, crc(d[:450])), (450, crc(d[450:]))]],
                [('a', 'data', 0o100644), ('b', 'data', 0o100644)])


@seed('7zip.oversized__unpack-size-two-pow-62')
def _():
    c = bz2.compress(TEXT)
    return arc7([c], [folder([C_BZ2], [1 << 62])],
                [[(len(TEXT), crc(TEXT)), (1 << 61, 0)]],
                [('ok', 'data', 0o100644), ('huge', 'data', 0o100644)])


# --------------------------------------------------- shared RAR LZ encoder

class Bits:
    def __init__(self):
        self.v = 0
        self.n = 0

    def put(self, v, n):
        self.v = (self.v << n) | (v & ((1 << n) - 1))
        self.n += n

    def align(self):
        self.put(0, -self.n % 8)

    def data(self):
        pad = -self.n % 8
        return (self.v << pad).to_bytes((self.n + pad) // 8, 'big')


def canon(lens):
    codes = {}
    code = 0
    for length in range(1, 16):
        for s, n in enumerate(lens):
            if n == length:
                codes[s] = (code, length)
                code += 1
        code <<= 1
    return codes


class Lz:
    """RAR 2.9 and RAR 5 share the length and distance slot layout."""

    def __init__(self, v5, literal_len=9):
        self.v5 = v5
        if v5:
            self.lens = [[literal_len] * 256 + [7] * 50, [6] * 64, [4] * 16, [6] * 44]
            self.F, self.R, self.O, self.M = 256, 257, 258, 262
        else:
            self.lens = [[literal_len] * 256 + [7] * 43, [6] * 60, [5] * 17, [5] * 28]
            self.F, self.R, self.O, self.M = 257, 258, 259, 271
        self.codes = [canon(x) for x in self.lens]
        self.w = Bits()
        self.out = bytearray()
        self.old = [1, 1, 1, 1]
        self.last = 0
        self.has_table = False

    def tables(self):
        w = self.w
        if not self.v5:
            w.put(0, 2)             # LZ block, do not keep the old table
        flat = sum(self.lens, [])
        used = set(flat) | {16, 17}
        pre = [3 if i in used else 0 for i in range(20)]
        for n in pre:
            w.put(n, 4)
        pc = canon(pre)
        for v, grp in itertools.groupby(flat):
            r = len(list(grp)) - 1
            w.put(*pc[v])
            while r >= 11:
                k = min(r, 138)
                w.put(*pc[17])
                w.put(k - 11, 7)
                r -= k
            while r >= 3:
                k = min(r, 10)
                w.put(*pc[16])
                w.put(k - 3, 3)
                r -= k
            for _ in range(r):
                w.put(*pc[v])
        self.has_table = True

    def keep_tables(self):
        """RAR 2.9: end of block, then a table of zero differences."""
        w = self.w
        self.sym(0, 256)
        w.put(1, 1)
        w.align()
        w.put(1, 2)                 # LZ block, keep the old table
        for i in range(20):
            w.put(1 if i == 0 else 0, 4)
        w.put(0, sum(len(x) for x in self.lens))

    def sym(self, group, s):
        self.w.put(*self.codes[group][s])

    def lit(self, data):
        for c in data:
            self.sym(0, c)
        self.out += data

    def copy(self, dist, n):
        for _ in range(n):
            self.out.append(self.out[-dist] if dist <= len(self.out) else 0)

    def slot(self, group, base, v):
        if v < 8:
            self.sym(group, base + v)
        else:
            lb = v.bit_length() - 3
            self.sym(group, base + 4 * (lb + 1) + ((v >> lb) & 3))
            self.w.put(v, lb)

    def match(self, dist, n):
        if self.v5:
            adj = 2 + (dist > 0x100) + (dist > 0x2000) + (dist > 0x40000)
        else:
            adj = 3 + (dist >= 0x2000) + (dist >= 0x40000)
        self.slot(0, self.M, n - adj)
        d = dist - 1
        if d < 4:
            self.sym(1, d)
        else:
            db = d.bit_length() - 2
            self.sym(1, 2 * (db + 1) + ((d >> db) & 1))
            if db >= 4:
                if db > 4:
                    self.w.put(d >> 4, db - 4)
                self.sym(2, d & 15)
            else:
                self.w.put(d, db)
        self.old = [dist] + self.old[:3]
        self.last = n
        self.copy(dist, n)

    def repeat(self):
        self.sym(0, self.R)
        self.copy(self.old[0], self.last)

    def cached(self, idx, n):
        self.sym(0, self.O + idx)
        self.slot(3, 0, n - 2)
        d = self.old.pop(idx)
        self.old.insert(0, d)
        self.last = n
        self.copy(d, n)

    def short(self, dist):
        """RAR 2.9 two-byte match with distance 1 to 4."""
        self.sym(0, 263)
        self.w.put(dist - 1, 2)
        self.old = [dist] + self.old[:3]
        self.last = 2
        self.copy(dist, 2)

    def filter5(self, start, length, kind, channels=1):
        self.sym(0, self.F)
        for v in (start, length):
            n = max(1, (v.bit_length() + 7) // 8)
            self.w.put(n - 1, 2)
            for c in v.to_bytes(n, 'little'):
                self.w.put(c, 8)
        self.w.put(kind, 3)
        if kind == 0:
            self.w.put(channels - 1, 5)

    def filter3(self, num, start, length, regs, code):
        b = Bits()

        def num_(v):
            if v < 16:
                b.put(0, 2)
                b.put(v, 4)
            elif v < 256:
                b.put(1, 2)
                b.put(v, 8)
            elif v < 65536:
                b.put(2, 2)
                b.put(v, 16)
            else:
                b.put(3, 2)
                b.put(v, 32)
        flags = 0xA0 | (0x10 if regs else 0)
        num_(num)
        num_(start)
        num_(length)
        if regs:
            b.put(sum(1 << i for i in regs), 7)
            for i in sorted(regs):
                num_(regs[i])
        if code:
            num_(len(code))
            for c in code:
                b.put(c, 8)
        body = b.data() + b'\0'
        n = len(body)
        self.sym(0, self.F)
        if n <= 6:
            self.w.put(flags | (n - 1), 8)
        elif n < 263:
            self.w.put(flags | 6, 8)
            self.w.put(n - 7, 8)
        else:
            self.w.put(flags | 7, 8)
            self.w.put(n, 16)
        for c in body:
            self.w.put(c, 8)

    def block5(self, last=True):
        n = self.w.n
        d = self.w.data()
        size = len(d)
        nb = 1 if size < 256 else 2
        fl = ((n - 1) & 7) | ((nb - 1) << 3) | (0x40 if last else 0)
        fl |= 0x80 if self.has_table else 0
        ck = 0x5A ^ fl ^ (size & 255) ^ (size >> 8)
        self.w = Bits()
        self.has_table = False
        return bytes([fl, ck & 255]) + size.to_bytes(nb, 'little') + d


# ------------------------------------------------------------------ RAR 1.5-4

RAR3 = b'Rar!\x1a\x07\x00'


def r3blk(kind, flags, body=b'', data=b'', size=None):
    h = bytes([kind]) + le16(flags) + le16(7 + len(body) if size is None else size) + body
    return le16(crc(h)) + h + data


R3MAIN = r3blk(0x73, 0, bytes(6))
R3END = r3blk(0x7B, 0x4000)


def r3file(name, data, plain=None, method=0x30, flags=0, attr=0o100644, tail=b'',
           psize=None, usize=None, fcrc=None, kind=0x74, ver=29, high=None, nlen=None):
    plain = data if plain is None else plain
    ps = len(data) if psize is None else psize
    us = len(plain) if usize is None else usize
    if high:
        flags |= 0x100
    body = (le32(ps) + le32(us) + b'\x03' + le32(crc(plain) if fcrc is None else fcrc)
            + le32(DOS) + bytes([ver, method]) + le16(len(name) if nlen is None else nlen)
            + le32(attr))
    if high:
        body += le32(high[0]) + le32(high[1])
    return r3blk(kind, 0x8000 | flags, body + name + tail, data)


def r3unicode(plain, uni):
    out = bytearray([0])
    for i in range(0, len(uni), 4):
        fl = 0
        part = bytearray()
        for j, ch in enumerate(uni[i:i + 4]):
            o = ord(ch)
            if o > 255:
                fl |= 2 << (6 - 2 * j)
                part += le16(o)
            else:
                part.append(o)
        out.append(fl)
        out += part
    return plain + b'\0' + bytes(out)


def forge(n, target):
    """Bytes with the length, CRC and xor byte that identify a RarVM program."""
    top = {v >> 24: i for i, v in enumerate(CRCTAB)}
    s = target ^ 0xFFFFFFFF
    for _ in range(4):
        i = top[s >> 24]
        s = (((s ^ CRCTAB[i]) << 8) & 0xFFFFFFFF) | i
    for k in range(1 << 15):
        b = bytearray(n - 4)
        b[1] = k & 0x7F
        b[2] = k >> 7
        b += le32(s ^ crc(bytes(b)) ^ 0xFFFFFFFF)
        x = 0
        for c in b:
            x ^= c
        if x == 0 and crc(bytes(b)) == target:
            return bytes(b)
    raise ValueError('no program found')


def vm_delta():
    return forge(29, 0x0E06077D)


def vm_e8():
    return forge(53, 0xAD576887)


def lz3_sample():
    z = Lz(False)
    z.tables()
    z.lit(TEXT[:70])
    z.match(45, 20)
    z.match(9, 12)
    z.repeat()
    z.cached(1, 9)
    z.short(3)
    z.keep_tables()
    z.lit(b'second block')
    z.match(100, 40)
    z.match(1, 60)
    return z


@seed('rar.valid__stored-unicode-exttime-symlink-comment')
def _():
    ext = le16(0xB980) + b'\x11\x22\x33' + le32(DOS) + b'\x44' + le32(DOS)
    return (RAR3 + R3MAIN
            + r3file(b'CMT', b'a comment', kind=0x7A)
            + r3file(b'dir', b'', flags=0xE0, attr=0o40755)
            + r3file(r3unicode(b'caf_.txt', 'caf\u0119.txt'), TEXT[:80],
                     flags=0x1200, tail=ext)
            + r3file(b'dir\\link', b'../target', attr=0o120777)
            + R3END)


@seed('rar.valid__lzss-all-match-kinds-kept-table')
def _():
    z = lz3_sample()
    return (RAR3 + R3MAIN
            + r3file(b'lz.txt', z.w.data() + bytes(4), bytes(z.out), 0x33) + R3END)


@seed('rar.valid__ppmd-variant-h-block')
def _():
    # PPMd flag + new-memory flag + order 6, 1 MiB; zero code gives zero bytes.
    d = bytes([0x80 | 0x20 | 5, 0]) + bytes(4 + 80)
    return RAR3 + R3MAIN + r3file(b'zeros', d, bytes(400), 0x35) + R3END


@seed('rar.valid__vm-delta-and-e8-filters')
def _():
    p1 = TEXT[:60]
    z = Lz(False)
    z.tables()
    z.filter3(0, 0, len(p1), {0: 3}, vm_delta())
    z.lit(delta_encode(p1, 3))
    z.filter3(2, 0, len(X86), {}, vm_e8())
    z.lit(call_encode(X86, len(p1)))
    z.lit(b'tail')
    return (RAR3 + R3MAIN
            + r3file(b'filtered', z.w.data() + bytes(4), p1 + X86 + b'tail', 0x33)
            + R3END)


@seed('rar.boundary__distance-past-start-max-length')
def _():
    z = Lz(False)
    z.tables()
    z.lit(b'abcd')
    z.match(4, 258)
    z.match(262, 3)
    z.match(266, 4)
    z.match(0x1FFF, 5)
    z.match(0x2000, 5)
    return (RAR3 + R3MAIN
            + r3file(b'edge', z.w.data() + bytes(4), bytes(z.out), 0x31) + R3END)


@seed('rar.boundary__empty-name-zero-and-one-byte-files')
def _():
    d = bytes([0x80 | 0x20 | 0x1F, 0]) + bytes(40)     # highest PPMd order
    return (RAR3 + R3MAIN + r3file(b'', b'') + r3file(b'0', b'', method=0x33)
            + r3file(b'1', b'x', high=(0, 0)) + r3file(b'n' * 1000, b'y')
            + r3file(b'order64', d, b'\0', 0x35) + R3END)


@seed('rar.semantic__filter-longer-than-file-bad-crc')
def _():
    z = Lz(False)
    z.tables()
    z.filter3(0, 5, 5000, {0: 100, 4: 60}, vm_delta())
    z.lit(TEXT[:50])
    z.filter3(1, 0, 20, {0: 0}, b'')
    z.lit(TEXT[:50])
    return (RAR3 + R3MAIN
            + r3file(b'f', z.w.data() + bytes(4), bytes(z.out), 0x33, fcrc=0xDEADBEEF)
            + R3END)


@seed('rar.malformed__oversubscribed-huffman-table')
def _():
    z = Lz(False, literal_len=4)
    z.tables()
    return (RAR3 + R3MAIN
            + r3file(b'bad', z.w.data() + TEXT[:40], TEXT[:100], 0x33) + R3END)


@seed('rar.truncated__lzss-data-cut')
def _():
    z = lz3_sample()
    d = z.w.data()
    f = r3file(b'cut.txt', d, bytes(z.out), 0x33)
    return RAR3 + R3MAIN + f[:len(f) - len(d) // 3]


@seed('rar.oversized__high-size-fields')
def _():
    z = lz3_sample()
    return (RAR3 + R3MAIN
            + r3file(b'huge', z.w.data(), bytes(z.out), 0x33,
                     psize=0xFFFFFFF0, usize=0xFFFFFFFF, high=(0xFF, 0x3FFFFFFF)))


# --------------------------------------------------------------------- RAR 5

RAR5 = b'Rar!\x1a\x07\x01\x00'


def vint(v):
    out = bytearray()
    while v > 127:
        out.append((v & 127) | 128)
        v >>= 7
    out.append(v)
    return bytes(out)


def r5blk(kind, body, extra=b'', data=None, flags=0, dsize=None):
    flags |= (1 if extra else 0) | (2 if data is not None else 0)
    b = vint(kind) + vint(flags)
    if extra:
        b += vint(len(extra))
    if data is not None:
        b += vint(len(data) if dsize is None else dsize)
    b += body + extra
    h = vint(len(b)) + b
    return le32(crc(h)) + h + (data or b'')


def r5x(kind, data):
    b = vint(kind) + data
    return vint(len(b)) + b


def r5file(name, data=b'', plain=None, method=0, solid=0, dic=0, extra=b'', isdir=False,
           usize=None, dsize=None, mode=0o100644, kind=2, fcrc=None):
    plain = data if plain is None else plain
    ff = 1 | 2 if isdir else 2 | 4
    b = vint(ff) + vint(len(plain) if usize is None else usize) + vint(mode)
    b += le32(1700000000)
    if not isdir:
        b += le32(crc(plain) if fcrc is None else fcrc)
    b += vint((solid << 6) | (method << 7) | (dic << 10)) + vint(1)
    b += vint(len(name)) + name
    return r5blk(kind, b, extra, None if isdir else data, dsize=dsize)


R5MAIN = r5blk(1, vint(0))
R5END = r5blk(5, vint(0))


def blake2sp(d):
    leaves = [bytearray() for _ in range(8)]
    for i in range(0, len(d), 64):
        leaves[(i // 64) % 8] += d[i:i + 64]
    kw = dict(digest_size=32, fanout=8, depth=2, inner_size=32)
    root = b''.join(hashlib.blake2s(bytes(x), node_offset=i, node_depth=0,
                                    last_node=i == 7, **kw).digest()
                    for i, x in enumerate(leaves))
    return hashlib.blake2s(root, node_offset=0, node_depth=1, last_node=True, **kw).digest()


def lz5_sample():
    z = Lz(True)
    z.tables()
    z.lit(TEXT[:80])
    z.match(45, 20)
    z.match(9, 12)
    z.repeat()
    z.cached(1, 30)
    z.lit(b'literals')
    z.match(1, 300)
    z.match(0x101, 20)
    return z


@seed('rar5.valid__stored-extras-blake2-links-owner')
def _():
    d = TEXT[:200]
    extra = (r5x(2, vint(0) + blake2sp(d))
             + r5x(3, vint(0x0F) + le32(1700000000) + le32(1700000001) + le32(1700000002))
             + r5x(4, vint(0) + vint(3))
             + r5x(6, vint(0x0F) + vint(4) + b'user' + vint(5) + b'group'
                   + vint(1000) + vint(1000)))

    def redir(kind, target):
        return r5x(5, vint(kind) + vint(0) + vint(len(target)) + target)
    return (RAR5 + r5blk(1, vint(0), r5x(1, vint(1) + vint(0)))
            + r5file(b'CMT', b'comment\0', kind=3)
            + r5file(b'dir', isdir=True, mode=0o40755)
            + r5file(b'dir/file', d, extra=extra)
            + r5file(b'sym', extra=redir(1, b'dir/file'), mode=0o120777)
            + r5file(b'hard', extra=redir(4, b'dir/file')) + R5END)


@seed('rar5.valid__lz-distance-cache')
def _():
    z = lz5_sample()
    return RAR5 + R5MAIN + r5file(b'lz', z.block5(), bytes(z.out), 3) + R5END


@seed('rar5.valid__delta-e8-e8e9-arm-filters')
def _():
    z = Lz(True)
    z.tables()
    plain = bytearray()
    d = TEXT[:60]
    z.filter5(0, len(d), 0, 3)
    z.lit(delta_encode(d, 3))
    plain += d
    for kind, ops in ((1, (0xE8,)), (2, (0xE8, 0xE9))):
        x = X86 if kind == 1 else X86.replace(b'\x31\xc0\xe8', b'\x31\xc0\xe9')
        z.filter5(0, len(x), kind)
        z.lit(call_encode(x, len(plain), ops))
        plain += x
    z.filter5(0, len(ARM), 3)
    z.lit(arm_encode(ARM, len(plain)))
    plain += ARM
    z.lit(b'end')
    plain += b'end'
    return RAR5 + R5MAIN + r5file(b'flt', z.block5(), bytes(plain), 5) + R5END


@seed('rar5.valid__solid-files-multi-block-table-reuse')
def _():
    z = Lz(True)
    z.tables()
    z.lit(TEXT[:90])
    a = z.block5(last=False)
    z.match(50, 25)
    z.lit(b'reused tables')
    a += z.block5()
    n = len(z.out)
    z.tables()
    z.match(n, 60)              # reaches back into the first file
    z.lit(b'solid')
    b = z.block5()
    return (RAR5 + r5blk(1, vint(4))
            + r5file(b'one', a, bytes(z.out[:n]), 3)
            + r5file(b'two', b, bytes(z.out[n:]), 3, solid=1) + R5END)


@seed('rar5.boundary__filter-min-length-max-channels')
def _():
    z = Lz(True)
    z.tables()
    z.filter5(0, 4, 0, 32)
    z.lit(delta_encode(b'abcd', 32))
    z.filter5(0, 5, 1)
    z.lit(b'\x90\x90\x90\x90\x90')
    z.match(9, 2)
    z.match(11, 0x1001)
    z.filter5(0, 3, 0, 1)
    z.lit(b'xyz')
    plain = b'abcd' + bytes(z.out[4:])
    return RAR5 + R5MAIN + r5file(b'edge', z.block5(), plain, 1) + R5END


@seed('rar5.boundary__name-length-2047-2048')
def _():
    long_zero = b'\x80' * 9 + b'\x00'
    skip = r5blk(0x7F, long_zero, flags=4)      # unknown type, skip if unknown
    return (RAR5 + R5MAIN + r5file(b'1', b'x') + r5file(b'e', b'') + skip
            + r5file(b'a' * 2047, b'y') + r5file(b'b' * 2048, b'z') + R5END)


@seed('rar5.semantic__solid-window-size-changes')
def _():
    z = lz5_sample()
    p1 = bytes(z.out)
    a = z.block5()
    z.tables()
    z.match(len(p1), 40)
    z.match(0x1F000, 30)
    b = z.block5()
    crypt = r5x(1, vint(0) + vint(1) + b'\x0f' + bytes(32))
    return (RAR5 + r5blk(1, vint(4)) + r5file(b'one', a, p1, 3, dic=1)
            + r5file(b'two', b, bytes(z.out[len(p1):]), 3, solid=1, dic=0, fcrc=1)
            + r5file(b'three', b, b'q' * 70, 2, solid=1, dic=2)
            + r5file(b'enc', b'0123456789abcdef', extra=crypt) + R5END)


@seed('rar5.malformed__unknown-filter-type')
def _():
    z = Lz(True)
    z.tables()
    z.lit(b'abcdefgh')
    z.filter5(0, 16, 6)
    z.lit(TEXT[:40])
    return RAR5 + R5MAIN + r5file(b'bad', z.block5(), bytes(z.out), 3) + R5END


@seed('rar5.truncated__compressed-block-cut')
def _():
    z = Lz(True)
    z.tables()
    z.lit(TEXT[:100])
    a = z.block5(last=False)
    z.lit(TEXT[100:200])
    b = z.block5()
    f = r5file(b'cut', a + b, bytes(z.out), 3)
    return RAR5 + R5MAIN + f[:-len(b) // 2]


@seed('rar5.oversized__huge-unpacked-size-and-filter')
def _():
    z = Lz(True)
    z.tables()
    z.filter5(0, 0x400000, 2)
    z.lit(TEXT[:60])
    z.match(1, 0x1001)
    return (RAR5 + R5MAIN
            + r5file(b'huge', z.block5(last=False), b'', 3, usize=1 << 62, dsize=1 << 40))


# ---------------------------------------------------------------------- XAR

XENC = {
    'octet-stream': lambda b: b,
    'x-gzip': lambda b: zlib.compress(b, 9),
    'x-bzip2': bz2.compress,
    'x-lzma': lambda b: lzma.compress(b, format=lzma.FORMAT_ALONE),
    'x-xz': lzma.compress,
}


class Xar:
    def __init__(self, alg='sha1'):
        self.alg = alg
        self.hsize = {'sha1': 20, 'md5': 16, 'none': 0}[alg]
        self.heap = bytearray()

    def blob(self, raw, enc='octet-stream', tag='data', head='', style='sha1',
             length=None, size=None, offset=None):
        c = XENC[enc](raw)
        off = self.hsize + len(self.heap) if offset is None else offset
        self.heap += c

        def hx(b):
            return hashlib.new(style, b).hexdigest()
        return (f'<{tag}>{head}<length>{len(c) if length is None else length}</length>'
                f'<offset>{off}</offset><size>{len(raw) if size is None else size}</size>'
                f'<encoding style="application/{enc}"/>'
                f'<extracted-checksum style="{style}">{hx(raw)}</extracted-checksum>'
                f'<archived-checksum style="{style}">{hx(c)}</archived-checksum></{tag}>')

    def build(self, files, usize=None, raw_xml=None):
        ck = ''
        if self.hsize:
            ck = (f'<checksum style="{self.alg}"><size>{self.hsize}</size>'
                  f'<offset>0</offset></checksum>')
        xml = raw_xml or ('<?xml version="1.0" encoding="UTF-8"?>\n<xar><toc>'
                          '<creation-time>2024-01-01T00:00:00</creation-time>'
                          f'{ck}{files}</toc></xar>')
        x = xml.encode()
        toc = zlib.compress(x, 9)
        num = {'none': 0, 'sha1': 1, 'md5': 2}[self.alg]
        h = struct.pack('>4sHHQQI', b'xar!', 28, 1, len(toc),
                        len(x) if usize is None else usize, num)
        d = hashlib.new(self.alg, toc).digest() if self.hsize else b''
        return h + toc + d + bytes(self.heap)


def xfile(i, name, kind='file', inner='', mode='0644', attr=''):
    return (f'<file id="{i}"><name>{name}</name><type{attr}>{kind}</type>'
            f'<mode>{mode}</mode><uid>1000</uid><gid>1000</gid><user>user</user>'
            f'<group>group</group><mtime>2024-01-02T03:04:05Z</mtime>'
            f'<atime>2024-01-02T03:04:06Z</atime><ctime>2024-01-02T03:04:07Z</ctime>'
            f'{inner}</file>')


@seed('xar.valid__nested-dirs-gzip-bzip2')
def _():
    x = Xar()
    a = xfile(3, 'a.gz', inner=x.blob(TEXT, 'x-gzip'))
    b = xfile(4, 'b.bz2', inner=x.blob(TEXT, 'x-bzip2', style='md5'))
    c = xfile(5, 'c.raw', inner=x.blob(TEXT[:50]))
    return x.build(xfile(1, 'top', 'directory', xfile(2, 'sub', 'directory', a, '0755') + b,
                         '0755') + c)


@seed('xar.valid__lzma-xz-md5-toc')
def _():
    x = Xar('md5')
    return x.build(xfile(1, 'a', inner=x.blob(TEXT, 'x-lzma'))
                   + xfile(2, 'b', inner=x.blob(TEXT, 'x-xz', style='md5')))


@seed('xar.valid__hardlink-symlink-devices')
def _():
    x = Xar()
    dev = '<device><major>8</major><minor>1</minor></device>'
    return x.build(
        xfile(1, 'orig', 'hardlink', x.blob(TEXT, 'x-gzip'), attr=' link="original"')
        + xfile(2, 'hard', 'hardlink', attr=' link="1"')
        + xfile(3, 'sym', 'symlink', '<link type="file">orig</link>', '0777')
        + xfile(4, 'chr', 'character special', dev)
        + xfile(5, 'blk', 'block special', dev)
        + xfile(6, 'pipe', 'fifo') + xfile(7, 'sock', 'socket'))


@seed('xar.valid__xattr-file-flags-base64-name')
def _():
    x = Xar()
    ea = (x.blob(b'attribute value', 'x-gzip', 'ea', '<name>user.one</name><fstype>ext3</fstype>')
          + x.blob(b'second', 'x-bzip2', 'ea', '<name>user.two</name>'))
    fl = ('<flags><UserNoDump/><UserImmutable/><SystemArchived/></flags>'
          '<ext2><NoDump/><Immutable/><AppendOnly/></ext2>')
    f = xfile(1, 'NAME', inner=x.blob(TEXT, 'x-gzip') + ea + fl)
    f = f.replace('<name>NAME<', '<name enctype="base64">ZsOpLnR4dA==<')
    return x.build(f)


@seed('xar.boundary__no-checksum-zero-and-max-ids')
def _():
    x = Xar('none')
    return x.build(xfile(0, 'empty', inner=x.blob(b''))
                   + xfile(1, 'one', inner=x.blob(b'x'))
                   + xfile(18446744073709551615, 'maxid', inner=x.blob(b'', 'x-gzip'))
                   + xfile(18446744073709551616, '', mode='07777')
                   + xfile(2, 'nodata'))


@seed('xar.boundary__deep-directory-nesting')
def _():
    x = Xar()
    inner = xfile(200, 'leaf', inner=x.blob(b'leaf', 'x-gzip'))
    for i in range(120, 0, -1):
        inner = f'<file id="{i}"><name>d</name><type>directory</type>{inner}</file>'
    return x.build(inner)


@seed('xar.semantic__overlapping-heap-wrong-lengths')
def _():
    x = Xar()
    a = x.blob(TEXT, 'x-gzip', size=10)
    b = x.blob(TEXT, 'x-bzip2', offset=24, length=30)
    c = x.blob(TEXT, 'x-xz', length=40, size=100000)
    d = x.blob(b'plain', 'octet-stream', offset=0, size=3)
    d = d.replace('<extracted-checksum style="sha1">', '<extracted-checksum style="md5">')
    return x.build(xfile(1, 'a', inner=a) + xfile(1, 'b', inner=b)
                   + xfile(3, 'c', inner=c) + xfile(4, 'd', 'directory', inner=d)
                   + xfile(5, 'h', 'hardlink', attr=' link="99"'))


@seed('xar.malformed__mismatched-tags-unknown-elements')
def _():
    x = Xar()
    blob = x.blob(TEXT, 'x-gzip').replace('<length>', '<length>-9z')
    f = (xfile(1, 'ok', inner=blob + '<unknown><data><x/></data></unknown>')
         .replace('2024-01-02T03', '20x4-99-02T3').replace('0644', '0998'))
    return x.build('', raw_xml='<?xml version="1.0"?><xar><toc><checksum style="sha1">'
                   '<size>20</size><offset>0</offset></checksum>' + f
                   + '<file id="2"><name>open</type></name></toc></xar>')


@seed('xar.truncated__bzip2-heap-cut')
def _():
    x = Xar()
    f = (xfile(1, 'a', inner=x.blob(TEXT, 'x-gzip'))
         + xfile(2, 'b', inner=x.blob(TEXT, 'x-bzip2')))
    return x.build(f)[:-50]


@seed('xar.oversized__huge-data-and-xattr-lengths')
def _():
    x = Xar()
    ea = x.blob(b'v', 'octet-stream', 'ea', '<name>user.big</name>',
                length=1 << 40, size=1 << 40)
    return x.build(
        xfile(1, 'big', inner=x.blob(TEXT, 'x-gzip', length=1 << 62, size=(1 << 63) - 1))
        + xfile(2, 'far', inner=x.blob(TEXT, 'x-gzip', offset=1 << 61) + ea))


# ------------------------------------------------------------------ ISO 9660

SEC = 2048


def b32(v):
    return le32(v) + be32(v)


def b16(v):
    return struct.pack('<H', v) + struct.pack('>H', v)


ISODATE = bytes([124, 1, 2, 3, 4, 5, 0])


def drec(name, ext, size, flags=0, su=b''):
    b = (b'\0' + b32(ext) + b32(size) + ISODATE + bytes([flags, 0, 0]) + b16(1)
         + bytes([len(name)]) + name)
    if len(name) % 2 == 0:
        b += b'\0'
    b += su
    if len(b) % 2 == 0:
        b += b'\0'
    return bytes([len(b) + 1]) + b


def isodir(me, parent, recs, dot=b'', dotdot=b'', size=SEC, psize=SEC):
    b = drec(b'\0', me, size, 2, dot) + drec(b'\1', parent, psize, 2, dotdot) + b''.join(recs)
    if len(b) > size:
        raise ValueError('directory too large')
    return b.ljust(size, b'\0')


def volume(kind, root, rsize, blocks, ptl, ptm, ptsize, esc=b''):
    fill = b'\0' if kind == 2 else b' '
    vid = 'VOLUME'.encode('utf-16-be') if kind == 2 else b'VOLUME'
    b = bytes([kind]) + b'CD001\x01\x00' + fill * 32 + vid.ljust(32, fill) + bytes(8)
    b += b32(blocks) + esc.ljust(32, b'\0') + b16(1) + b16(1) + b16(SEC) + b32(ptsize)
    b += le32(ptl) + le32(0) + be32(ptm) + be32(0) + drec(b'\0', root, rsize, 2)
    b += fill * (813 - len(b)) + (b'2024010203040500' + b'\0') * 4 + b'\x01\x00'
    return b.ljust(SEC, b'\0')


def path_table(entries, big):
    out = b''
    for name, ext, parent in entries:
        out += bytes([len(name), 0]) + struct.pack('>IH' if big else '<IH', ext, parent) + name
        if len(name) % 2:
            out += b'\0'
    return out


TERM = (b'\xffCD001\x01').ljust(SEC, b'\0')


def iso(sectors, dirs=(), blocks=None, rsize=SEC, extra=None):
    total = max(k + (len(v) + SEC - 1) // SEC for k, v in sectors.items())
    blocks = blocks or total
    ents = [(b'\0', 21, 1)] + list(dirs)
    pl, pm = path_table(ents, False), path_table(ents, True)
    allsec = {16: volume(1, 21, rsize, blocks, 19, 20, len(pl)), 17: TERM, 19: pl, 20: pm}
    allsec.update(extra or {})
    allsec.update(sectors)
    img = bytearray(total * SEC)
    for lba, d in allsec.items():
        img[lba * SEC:lba * SEC + len(d)] = d
    return bytes(img)


def su(sig, data):
    return sig + bytes([4 + len(data), 1]) + data


def px(mode, nlink=1, ino=1):
    return su(b'PX', b32(mode) + b32(nlink) + b32(1000) + b32(1000) + b32(ino))


TF = su(b'TF', b'\x0e' + ISODATE * 3)


def nm(name, flags=0):
    return su(b'NM', bytes([flags]) + name)


def ce(block, off, size):
    return su(b'CE', b32(block) + b32(off) + b32(size))


SP = su(b'SP', b'\xbe\xef\x00')
ER = su(b'ER', bytes([10, 0, 0, 1]) + b'RRIP_1991A')
ROOTSU = SP + px(0o40755, 2) + TF + ER


def rr(name, mode, nlink=1, ino=1):
    return px(mode, nlink, ino) + TF + nm(name)


def zisofs(raw, lb=15, usize=None):
    blk = [zlib.compress(raw[i:i + (1 << lb)], 9) for i in range(0, len(raw), 1 << lb)]
    off = 16 + 4 * (len(blk) + 1)
    ptr = le32(off)
    for b in blk:
        off += len(b)
        ptr += le32(off)
    return (b'\x37\xe4\x53\x96\xc9\xdb\xd6\x07'
            + le32(len(raw) if usize is None else usize)
            + bytes([4, lb, 0, 0]) + ptr + b''.join(blk))


def zf(size, lb=15):
    return su(b'ZF', b'pz' + bytes([4, lb]) + b32(size))


@seed('iso9660.valid__rockridge-symlink-device-continuation')
def _():
    cont = nm(b'-continued-in-another-sector.txt') + TF
    sl = su(b'SL', b'\x00' + b'\x08\x00' + b'\x00\x03usr' + b'\x04\x00' + b'\x02\x00'
            + b'\x00\x04file')
    n = len(TEXT)
    root = isodir(21, 21, [
        drec(b'CHR.;1', 0, 0, 0, rr(b'chr', 0o20644, 1, 5) + su(b'PN', b32(8) + b32(1))),
        drec(b'HARD.;1', 24, n, 0, rr(b'hard', 0o100644, 2, 9)),
        drec(b'LONG.;1', 24, n, 0, px(0o100644, 2, 9) + nm(b'long', 1)
             + ce(23, 0, len(cont))),
        drec(b'SUB', 22, SEC, 2, rr(b'sub', 0o40755, 2, 3)),
        drec(b'SYM.;1', 0, 0, 0, rr(b'sym', 0o120777, 1, 6) + sl),
    ], ROOTSU)
    sub = isodir(22, 21, [drec(b'F.;1', 25, 5, 0, rr(b'f', 0o100600, 1, 10))],
                 px(0o40755, 2, 3), px(0o40755, 3, 1))
    return iso({21: root, 22: sub, 23: cont, 24: TEXT, 25: b'hello'.ljust(SEC, b'\0')},
               [(b'SUB', 22, 1)])


@seed('iso9660.valid__joliet-boot-record')
def _():
    def u(s):
        return s.encode('utf-16-be')
    n = len(TEXT)
    root = isodir(21, 21, [drec(b'FILE.TXT;1', 27, n), drec(b'SUB', 22, SEC, 2)])
    sub = isodir(22, 21, [drec(b'B.;1', 28, 3)])
    jroot = isodir(25, 25, [drec(u('a long f\u00efle name.txt'), 27, n),
                            drec(u('sub directory'), 26, SEC, 2)])
    jsub = isodir(26, 25, [drec(u('\u65e5\u672c'), 28, 3)])
    ents = [(b'\0', 25, 1), (u('sub directory'), 26, 1)]
    jl = path_table(ents, False)
    boot = (b'\0CD001\x01' + b'EL TORITO SPECIFICATION'.ljust(64, b'\0') + le32(28))
    extra = {17: boot.ljust(SEC, b'\0'),
             18: volume(2, 25, SEC, 29, 23, 24, len(jl), b'%/E'),
             23: jl, 24: path_table(ents, True)}
    # the terminator and the primary path tables follow the three descriptors
    extra[19] = TERM
    prim = [(b'\0', 21, 1), (b'SUB', 22, 1)]
    pl = path_table(prim, False)
    extra[20] = pl
    extra[16] = volume(1, 21, SEC, 29, 20, 0, len(pl))
    return iso({21: root, 22: sub, 25: jroot, 26: jsub, 27: TEXT,
                28: b'abc'.ljust(SEC, b'\0')}, extra=extra)


@seed('iso9660.valid__zisofs-multiple-blocks')
def _():
    raw = (TEXT * 250)[:70000]
    z = zisofs(raw)
    root = isodir(21, 21, [
        drec(b'Z.;1', 22, len(z), 0, rr(b'z.txt', 0o100644, 1, 2) + zf(len(raw)))], ROOTSU)
    return iso({21: root, 22: z.ljust(SEC, b'\0')})


@seed('iso9660.valid__relocated-directory-multi-extent')
def _():
    root = isodir(21, 21, [
        drec(b'A', 22, SEC, 2, rr(b'a', 0o40755, 3, 2)),
        drec(b'MULTI.;1', 26, SEC, 0x80, rr(b'multi', 0o100644, 1, 7)),
        drec(b'MULTI.;1', 28, 100, 0, rr(b'multi', 0o100644, 1, 7)),
        drec(b'RR_MOVED', 23, SEC, 2, rr(b'rr_moved', 0o40755, 3, 3)),
    ], SP + px(0o40755, 4) + TF + ER)
    a = isodir(22, 21, [drec(b'DEEP', 24, SEC, 0,
                             rr(b'deep', 0o40755, 2, 4) + su(b'CL', b32(24)))],
               px(0o40755, 3, 2), px(0o40755, 4))
    moved = isodir(23, 21, [drec(b'DEEP', 24, SEC, 2,
                                 rr(b'deep', 0o40755, 2, 4) + su(b'RE', b''))],
                   px(0o40755, 3, 3), px(0o40755, 4))
    deep = isodir(24, 23, [drec(b'F.;1', 25, 4, 0, rr(b'f', 0o100644, 1, 5))],
                  px(0o40755, 2, 4), px(0o40755, 3, 3) + su(b'PL', b32(22)))
    return iso({21: root, 22: a, 23: moved, 24: deep, 25: b'deep', 26: (TEXT * 6)[:SEC],
                28: TEXT[:100].ljust(SEC, b'\0')},
               [(b'A', 22, 1), (b'RR_MOVED', 23, 1), (b'DEEP', 24, 3)])


@seed('iso9660.boundary__continuation-ends-at-sector-end')
def _():
    part = nm(b'x' * 250, 1) + nm(b'y' * 5)
    off = SEC - len(part)
    cont = bytes(off) + part
    root = isodir(21, 21, [
        drec(b'A.;1', 23, 1, 0, px(0o100644, 1, 2) + ce(22, off, len(part))),
        drec(b'B.;1', 24, 1, 0, px(0o100644, 1, 3) + ce(22, off, len(part) + 1)),
        drec(b'C.;1', 24, 1, 0, px(0o100644, 1, 4) + nm(b'') + ce(22, SEC - 1, 1)),
    ], ROOTSU)
    return iso({21: root, 22: cont, 23: b'a', 24: b'b'.ljust(SEC, b'\0')})


@seed('iso9660.boundary__directory-record-fills-sector')
def _():
    sizes = [0, 1, SEC - 1, SEC, SEC + 1]
    ext = [0, 23, 24, 25, 26]
    recs = [drec(b'F%05d.TX;1' % i, ext[i % 5], sizes[i % 5]) for i in range(46)]
    root = isodir(21, 21, recs, size=2 * SEC, psize=2 * SEC)
    return iso({21: root, 23: b'1', 24: b'2' * SEC, 25: b'3' * SEC, 26: b'4' * (2 * SEC)},
               rsize=2 * SEC)


@seed('iso9660.semantic__directory-loop-endian-conflict')
def _():
    f = bytearray(drec(b'E.;1', 23, 40, 0, rr(b'e', 0o40755, 9, 1)))
    f[6:10] = be32(21)          # big-endian extent disagrees
    f[14:18] = be32(4000)       # big-endian size disagrees
    root = isodir(21, 21, [
        drec(b'D', 22, SEC, 2, rr(b'd', 0o100644, 1, 1)), bytes(f),
        drec(b'Z.;1', 23, 40, 0, rr(b'z', 0o100644, 1, 2) + zf(999999))], ROOTSU)
    sub = isodir(22, 21, [drec(b'LOOP', 21, SEC, 2, rr(b'loop', 0o40755, 2, 1)),
                          drec(b'SELF', 22, SEC, 2, rr(b'self', 0o40755, 2, 1))],
                 px(0o40755))
    return iso({21: root, 22: sub, 23: TEXT.ljust(SEC, b'\0')}, [(b'D', 22, 1)])


@seed('iso9660.malformed__bad-susp-lengths-zisofs-pointers')
def _():
    z = bytearray(zisofs(TEXT * 3))
    z[16:20] = le32(0xFFFFFFF0)
    z[20:24] = le32(3)
    badsl = su(b'SL', b'\x00\x00\xf0ab\x40\x01')
    root = isodir(21, 21, [
        drec(b'A.;1', 23, 3, 0, px(0o100644) + b'NM\x03\x01' + b'TF\x00\x01'),
        drec(b'B.;1', 0, 0, 0, px(0o120777) + badsl + nm(b'b')),
        drec(b'C.;1', 22, len(z), 0, rr(b'c', 0o100644) + zf(len(TEXT) * 3)),
        drec(b'D.;1', 23, 3, 0, b'TF\x05\x01\xff' + b'PX\x08\x01abcd' + b'NM\xff\x01\x00q'),
    ], ROOTSU)
    return iso({21: root, 22: bytes(z), 23: b'abc'.ljust(SEC, b'\0')})


@seed('iso9660.truncated__zisofs-data-cut')
def _():
    raw = bytes((i * i * 13 + i // 5) & 255 for i in range(3000))
    z = zisofs(raw)
    root = isodir(21, 21, [
        drec(b'A.;1', 22, 20, 0, rr(b'a', 0o100644, 1, 2)),
        drec(b'Z.;1', 23, len(z), 0, rr(b'z', 0o100644, 1, 3) + zf(len(raw)))], ROOTSU)
    return iso({21: root, 22: TEXT, 23: z})[:23 * SEC + len(z) // 2]


@seed('iso9660.oversized__huge-extents-and-zisofs-size')
def _():
    z = zisofs(TEXT, usize=0xFFFFFFFF)
    root = isodir(21, 21, [
        drec(b'BIG.;1', 23, 0xFFFFF800, 0x80, rr(b'big', 0o100644, 1, 2)),
        drec(b'BIG.;1', 0x200000, 0xFFFFFFFF, 0, rr(b'big', 0o100644, 1, 2)),
        drec(b'DIR', 24, 0x7FFFF800, 2, rr(b'dir', 0o40755, 2, 4)),
        drec(b'Z.;1', 22, 0xFFFFFFFF, 0, rr(b'z', 0o100644, 1, 3) + zf(0xFFFFFFFF)),
    ], ROOTSU)
    return iso({21: root, 22: z, 23: TEXT, 24: isodir(24, 21, [])}, blocks=0x7FFFFFFF)


# --------------------------------------------------------------------- main

def main():
    if len(sys.argv) != 2:
        print('usage: %s <output-directory>' % sys.argv[0], file=sys.stderr)
        return 2
    written = 0
    for name, fn in SEEDS:
        try:
            data = fn()
            if len(data) >= 65536:
                raise ValueError('seed is too large: %d bytes' % len(data))
            with open(os.path.join(sys.argv[1], name), 'wb') as f:
                f.write(data)
            written += 1
        except Exception as exc:
            print('%s: %s: %s' % (name, type(exc).__name__, exc), file=sys.stderr)
    print('%d of %d seeds written' % (written, len(SEEDS)))
    return 0 if written else 1


if __name__ == '__main__':
    sys.exit(main())
```