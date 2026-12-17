```python
#!/usr/bin/env python3
"""Generate cJSON fuzzing seeds (JSON text only; option bytes and NUL are added later)."""
import os
import sys

SEEDS = []


def seed(name):
    """Register a builder function under its output file name."""
    def register(func):
        SEEDS.append((name, func))
        return func
    return register


# --------------------------------------------------------------- number

@seed("number.valid__signed-exponents")
def number_signed_exponents():
    return b"[-12.5e-3,6.02E+23,1e0,-0,0.5]"


@seed("number.valid__seventeen-digit-roundtrip")
def number_roundtrip():
    # 15 digits do not round-trip, so the printer retries with 17.
    return b'{"sum":0.30000000000000004,"third":-0.33333333333333331}'


@seed("number.boundary__int-saturation")
def number_int_limits():
    top = 2**31 - 1
    low = -(2**31)
    values = [0, 1, top - 1, top, top + 1, low + 1, low, low - 1]
    return b"[" + b",".join(str(v).encode() for v in values) + b"]"


@seed("number.semantic__outside-double-range")
def number_out_of_range():
    # Infinity is printed as null; the tiny values underflow.
    return b"[1e309,-1e309,1e-400,-4.9e-324]"


@seed("number.malformed__second-point-and-double-sign")
def number_malformed():
    # All characters are collected as a number, but strtod stops early.
    return b"[1,2.5.6e+-3,4]"


@seed("number.truncated__ends-at-exponent")
def number_truncated():
    return b'{"rate":[10,-2.5e'


@seed("number.oversized__long-fraction")
def number_oversized():
    # Far longer than the 64-byte number buffer of older versions.
    return b"-0." + b"1234567890" * 150 + b"e+12"


# --------------------------------------------------------------- string

@seed("string.valid__all-short-escapes")
def string_short_escapes():
    return rb'{"k\t\"ey":"\b\f\n\r\t\"\\\/"}'


@seed("string.valid__unicode-escapes-all-widths")
def string_unicode_escapes():
    # One, two, three and four UTF-8 bytes, with both hex letter cases.
    return rb'["\u0024","\u00a2","\u20AC","\uD83D\uDE00"]'


@seed("string.valid__raw-utf8")
def string_raw_utf8():
    text = "\u00e9 \u4e2d\u6587 \U0001f680"
    return ('{"' + text + '":"' + text + '"}').encode("utf-8")


@seed("string.valid__raw-control-characters")
def string_raw_controls():
    # cJSON accepts these bytes and prints them back as escapes.
    return b'["' + bytes(range(1, 32)) + b'\x7f"]'


@seed("string.boundary__code-point-width-edges")
def string_width_edges():
    return (rb'["\u0001\u007f","\u0080\u07ff","\u0800\ud7ff\ue000\uffff",'
            rb'"\ud800\udc00","\udbff\udfff"]')


@seed("string.boundary__print-buffer-plus-one")
def string_print_buffer():
    # 253 characters need 257 bytes, one more than the default 256.
    return b'"' + b"a" * 253 + b'"'


@seed("string.semantic__high-surrogate-without-low")
def string_lone_surrogate():
    return rb'{"s":"x\ud83d\u0041y"}'


@seed("string.malformed__bad-hex-digit")
def string_bad_hex():
    return rb'["ok\u00e9","a\u12G4b"]'


@seed("string.truncated__ends-after-backslash")
def string_truncated():
    return b'{"key":"abc\\'


@seed("string.oversized__many-mixed-escapes")
def string_oversized():
    return b'"' + rb'\u20ac\n\ud83d\ude00text\"' * 130 + b'"'


# ------------------------------------------------------------ container

@seed("container.valid__mixed-types")
def container_mixed():
    return (b'{"id":7,"tags":["a",null,true],'
            b'"pos":{"x":1.5,"y":[-2,{"z":false}]},"end":"e"}')


@seed("container.valid__empty-in-every-position")
def container_empty():
    return b'[[],{},[[]],[{}],{"":{}},{"a":[],"b":{}}]'


@seed("container.boundary__depth-at-nesting-limit")
def container_depth():
    # 500 arrays and 500 objects: exactly CJSON_NESTING_LIMIT (1000).
    pairs = 500
    return b'[{"k":' * pairs + b"0" + b"}]" * pairs


@seed("container.semantic__duplicate-names")
def container_duplicates():
    return b'{"a":1,"A":2,"a":{"a":3,"a":[4]},"":5,"":6}'


@seed("container.malformed__mismatched-brackets")
def container_mismatched():
    return b'{"a":[1,{"b":2},3},"c":4]'


@seed("container.truncated__after-nested-colon")
def container_truncated():
    return b'{"a":{"b":[1,[2,3],{"c":'


@seed("container.oversized__wide-object")
def container_wide():
    members = [b'"k%d":[%d]' % (i, i) for i in range(280)]
    return b"{" + b",".join(members) + b"}"


# --------------------------------------------------------------- layout
# The parser rejects comments, and the target minifies only parsed input.
# Comments therefore follow a complete value, which is accepted whenever
# the require_termination option is off.

@seed("layout.valid__bom-whitespace-literals")
def layout_bom():
    # Every byte up to 0x20 counts as whitespace for cJSON.
    return (b"\xef\xbb\xbf \t\r\n[ true ,\x0b\x0cfalse\x01,"
            b"\r\n\tnull ] \n")


@seed("layout.valid__comment-markers-in-strings")
def layout_markers_in_strings():
    return (rb'{ "url" : "http://host/*x*/" , '
            rb'"q\"//" : "\\" , "r" : "/* \" */" }')


@seed("layout.valid__line-comments-after-value")
def layout_line_comments():
    return b'{ "a" : 1 } // first "quoted" /* text\n\t// second\r\n [ 2 ]\n'


@seed("layout.valid__block-comment-after-value")
def layout_block_comment():
    return b'[ 1 , 2 ] /* a * b / c\n // "d" **/ { "e" : 3 }'


@seed("layout.boundary__empty-comments-and-final-slash")
def layout_empty_comments():
    return b"0/**///\n/***/ 1 //\n/"


@seed("layout.boundary__bom-with-one-byte-value")
def layout_bom_minimum():
    # The shortest text for which the byte order mark is skipped.
    return b"\xef\xbb\xbf7"


@seed("layout.semantic__bom-in-name-and-literal-names")
def layout_lookalikes():
    return (b'{"\xef\xbb\xbfid":1,"id":2,"null":"null",'
            b'"true":false,"false":true}')


@seed("layout.malformed__open-string-after-value")
def layout_open_string():
    # With termination off, minify runs through the unclosed string.
    return rb'null "open \" // text /* more \\ '


@seed("layout.truncated__unclosed-block-comment")
def layout_unclosed_comment():
    return b'[ true ] /* never closed "x" *'


@seed("layout.oversized__long-whitespace-and-comment")
def layout_oversized():
    blank = b" \t\r\n" * 300
    return (blank + b"[" + blank + b"false" + b"]"
            + b"/*" + b"* /" * 400 + b"*/" + b" \n")


def main():
    if len(sys.argv) != 2:
        print("usage: generate.py OUTPUT_DIRECTORY", file=sys.stderr)
        return 2
    out_dir = sys.argv[1]
    written = 0
    for name, build in SEEDS:
        try:
            data = build()
            if len(data) >= 64 * 1024 - 5:
                raise ValueError("seed is too large")
            if b"\0" in data:
                raise ValueError("embedded NUL would end the text early")
            with open(os.path.join(out_dir, name), "wb") as handle:
                handle.write(data)
            written += 1
        except Exception as error:
            print(f"{name}: {error!r}", file=sys.stderr)
    print(f"wrote {written} of {len(SEEDS)} seeds")
    return 0 if written else 1


if __name__ == "__main__":
    sys.exit(main())
```