```python
"""Generate cJSON fuzzing seeds. Usage: python gen_seeds.py <existing-empty-dir>

Only the JSON text is written; the option bytes and final NUL are added later.
cJSON_Minify runs only after a successful parse, so comments are placed after
a complete root value, where parsing without required termination ignores them.
"""
import os
import sys

SEEDS = []


def seed(name):
    def register(func):
        SEEDS.append((name, func))
        return func
    return register


# ---------------------------------------------------------------- number

@seed("number.valid__exponent-forms")
def number_exponent_forms():
    return b"[-1.25E-7,3e+8,-0,0.5e0,6E2]"


@seed("number.valid__needs-17-digits")
def number_17_digits():
    # 15 digits do not round-trip, so the printer retries with 17.
    return b"[0.30000000000000004,-1.0000000000000002,0.1]"


@seed("number.boundary__int32-saturation")
def number_int_limits():
    limits = [0, 1]
    for limit in (2**31 - 1, -(2**31)):
        limits += [limit - 1, limit, limit + 1]
    return ("[" + ",".join(str(n) for n in limits) + "]").encode("ascii")


@seed("number.semantic__overflow-and-underflow")
def number_out_of_range():
    # Infinity is printed as null; tiny values become zero or subnormal.
    return b"[1e999,-1e999,1e-999,4.9e-324,1.7976931348623157e308]"


@seed("number.malformed__lenient-forms-then-stray-sign")
def number_malformed():
    # strtod tolerates the first three; the last leaves "+3" unread.
    return b"[007,1.,-.5,1e5+3]"


@seed("number.truncated__after-exponent-sign")
def number_truncated():
    return b'{"rate":[12.5,-6.02e+'


@seed("number.oversized__long-fraction")
def number_oversized():
    # Far beyond the 63 characters that fit a fixed number buffer.
    return b"-3." + b"1415926535" * 120 + b"e-5"


# ---------------------------------------------------------------- string

@seed("string.valid__all-short-escapes")
def string_short_escapes():
    return rb'"q\" b\\ s\/ \b\f\n\r\t end"'


@seed("string.valid__unicode-escape-hex-cases")
def string_unicode_escapes():
    return rb'["\u0041\u00e9\u20AC\uFfFd","\u001b[0m"]'


@seed("string.valid__surrogate-pairs")
def string_surrogate_pairs():
    return rb'"\ud83d\ude00-\uD800\uDC00-\udbff\udfff"'


@seed("string.valid__raw-utf8-and-control-bytes")
def string_raw_bytes():
    text = "\u00e9\u20ac\U0001f600".encode("utf-8")
    return b'["' + text + b'","\x01\x08\x09\x0a\x0c\x0d\x1f\x7f"]'


@seed("string.boundary__utf8-width-limits")
def string_width_limits():
    # Separate strings, because a decoded NUL hides whatever follows it.
    points = [0x0000, 0x0001, 0x007F, 0x0080, 0x07FF,
              0x0800, 0xD7FF, 0xE000, 0xFFFF]
    items = ['"\\u%04xz"' % point for point in points]
    return ("[" + ",".join(items) + "]").encode("ascii")


@seed("string.boundary__fills-256-byte-print-buffer")
def string_print_buffer():
    # 252 characters plus quotes and reserved bytes exactly fill 256 bytes.
    return b'"' + b"a" * 252 + b'"'


@seed("string.semantic__high-surrogate-before-high")
def string_lone_surrogate():
    return rb'["ok","\ud83d\ud83d\ude00"]'


@seed("string.malformed__bad-hex-and-unknown-escape")
def string_malformed():
    return rb'{"hex":"\u12G4","esc":"a\qb"}'


@seed("string.truncated__after-backslash")
def string_truncated():
    return b'{"msg":"tail\\'


@seed("string.oversized__output-expands-sixfold")
def string_oversized():
    # Each raw control byte is printed as a six-character escape.
    return b'"' + bytes(range(0x0E, 0x20)) * 150 + b'"'


# ------------------------------------------------------------- container

@seed("container.valid__empty-and-mixed")
def container_mixed():
    return (b'{"a":[],"b":{},"c":[[],{},[{}]],'
            b'"d":[1,"x",true,false,null,{"e":[0]}]}')


@seed("container.valid__empty-and-escaped-keys")
def container_keys():
    return rb'{"":0,"\u00e9\n":{"\"q\"":{"a\/b":[{"\\":""}]}}}'


@seed("container.boundary__array-depth-1000")
def container_depth():
    # 1000 is the default CJSON_NESTING_LIMIT; one more level is rejected.
    return b"[" * 1000 + b"]" * 1000


@seed("container.semantic__duplicate-names")
def container_duplicates():
    return rb'{"a":1,"A":2,"a":{"a":null,"\u0061":[3]},"a":"last"}'


@seed("container.malformed__trailing-comma-in-object")
def container_malformed():
    return b'{"a":[1,2],"b":{"c":3,}}'


@seed("container.truncated__after-nested-colon")
def container_truncated():
    return b'{"a":[1,{"b":[true,{"c":'


@seed("container.oversized__wide-object")
def container_oversized():
    members = ['"k%d":%d' % (i, i % 10) for i in range(400)]
    return ("{" + ",".join(members) + "}").encode("ascii")


# ---------------------------------------------------------------- layout

@seed("layout.valid__line-comment-after-root")
def layout_line_comment():
    return b'{"a" : 1} // note "quoted" /* inner\n[ 2 , 3 ]\r\n'


@seed("layout.valid__block-comment-after-root")
def layout_block_comment():
    return b'[1, 2] /* a * b / c\n // d **/ { "k" : "v w" }'


@seed("layout.valid__byte-order-mark-and-literals")
def layout_bom():
    return b'\xef\xbb\xbf { "t" : true , "f" : false , "n" : null }\r\n'


@seed("layout.valid__comment-markers-inside-strings")
def layout_markers_in_strings():
    return rb'{ "url" : "http://h/*x*/" , "q" : "a \" // b" , "s" : "\\" }'


@seed("layout.boundary__whitespace-bytes-1-to-32")
def layout_whitespace_bytes():
    # The parser skips every byte up to 32; Minify removes only four of them.
    blank = bytes(range(1, 33))
    return blank + b"[" + blank + b"true" + blank + b",null" + blank + b"]"


@seed("layout.boundary__empty-comments")
def layout_empty_comments():
    # Shortest block comments, then a line comment ending at the NUL.
    return b"0/**//***///"


@seed("layout.semantic__concatenated-documents")
def layout_concatenated():
    return b'null\n{"a" : 1}\n"b  c"\ntrue\t[ ]'


@seed("layout.malformed__lone-slash-and-open-string")
def layout_malformed():
    return rb'[false] / 1 /x "open \" string  '


@seed("layout.truncated__inside-block-comment")
def layout_truncated():
    return b'{"a" : null} /* cut *'


@seed("layout.oversized__long-whitespace-and-comments")
def layout_oversized():
    return (b"[" + b" \t\r\n" * 400 + b"1]"
            + b"/* c */ // d\n" * 80 + b"/*" + b"*" * 600 + b"/ 2")


def main():
    if len(sys.argv) != 2:
        print("usage: gen_seeds.py <output-dir>", file=sys.stderr)
        return 2
    out_dir = sys.argv[1]
    failures = 0
    for name, build in SEEDS:
        try:
            data = build()
            if len(data) >= 64 * 1024:
                raise ValueError("seed is too large")
            with open(os.path.join(out_dir, name), "wb") as handle:
                handle.write(data)
        except Exception as exc:
            failures += 1
            print(f"{name}: {exc!r}", file=sys.stderr)
    print(f"wrote {len(SEEDS) - failures} of {len(SEEDS)} seeds")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
```