```python
#!/usr/bin/env python3
"""Generate deterministic seed files for fuzzing cJSON.

Each seed holds only the JSON text. The four option bytes and the final NUL
are added later by the harness tooling.
"""
import os
import sys

SEEDS = []
BOM = b"\xef\xbb\xbf"
NESTING_LIMIT = 1000  # CJSON_NESTING_LIMIT
PRINT_BUFFER = 256    # initial buffer size used by cJSON_Print


def seed(name):
    def register(func):
        SEEDS.append((name, func))
        return func
    return register


# ---------------------------------------------------------------- number

@seed("number.valid__sign-fraction-exponent-forms")
def number_forms():
    return b"[-0,-0.0,0.5,-12.75,1.5e+3,2E-7,6e2,-3.25E+10]"


@seed("number.valid__seventeen-digit-precision")
def number_precision():
    # These do not survive %1.15g, so the printer retries with %1.17g.
    return (b"[0.30000000000000004,1.7976931348623157e308,"
            b"2.2250738585072014e-308,5e-324,9007199254740993]")


@seed("number.boundary__int-saturation-limits")
def number_int_limits():
    values = [0, 1]
    values += [2**31 - 2, 2**31 - 1, 2**31]
    values += [-(2**31) + 1, -(2**31), -(2**31) - 1]
    return b"[" + b",".join(str(v).encode() for v in values) + b"]"


@seed("number.semantic__overflow-to-infinity")
def number_infinity():
    # Infinity is printed as null; the last values underflow to zero.
    return b'{"inf":1e999,"neg":-1e999,"tiny":1e-999,"ntiny":-1e-999}'


@seed("number.malformed__lenient-forms-then-partial")
def number_malformed():
    # strtod accepts the first four, then stops inside the last one.
    return b"[007,1.,-.5,-00.50e+01,1e5-3]"


@seed("number.truncated__cut-in-exponent")
def number_truncated():
    return b'{"n":[1,2.5],"m":-12.5e-'


@seed("number.oversized__digits-around-64-and-400")
def number_oversized():
    # Some cJSON versions copy numbers into a 64-byte buffer.
    digits = b"1234567890" * 40
    return (b"[" + digits[:63] + b"," + digits[:64] + b",0."
            + digits + b"," + digits[:300] + b"e-290]")


# ---------------------------------------------------------------- string

@seed("string.valid__all-short-escapes")
def string_short_escapes():
    return rb'{"k\"\\\/":"\b\f\n\r\t\"\\\/ end"}'


@seed("string.valid__unicode-escapes-mixed-case-hex")
def string_unicode_escapes():
    return rb'["\u0041\u00e9\u20AC\uFb01","\u001f\u000a\u0022\u005C"]'


@seed("string.valid__surrogate-pairs")
def string_surrogates():
    return rb'{"\ud83d\ude00":"a\uD834\uDD1Eb\ud83c\udf0d"}'


@seed("string.valid__raw-utf8-and-control-bytes")
def string_raw():
    # cJSON accepts raw control characters and prints them as escapes.
    text = "\u00e9\u20ac\U0001f600".encode("utf-8")
    return b'["' + text + b'","\x01\x08\x09\x0a\x0c\x0d\x1f\x7f"]'


@seed("string.boundary__utf8-length-transitions")
def string_utf8_limits():
    return (rb'["","a","\u0001\u007f","\u0080\u07ff","\u0800\ud7ff",'
            rb'"\ue000\uffff","\ud800\udc00","\udbff\udfff"]')


@seed("string.boundary__print-buffer-first-growth")
def string_print_growth():
    # Quotes, terminator and the extra byte reserved by ensure() take 4
    # bytes, so this is one character more than the first buffer can hold.
    return b'"' + b"p" * (PRINT_BUFFER - 4 + 1) + b'"'


@seed("string.semantic__nul-escape-and-lone-surrogate")
def string_lone_surrogate():
    return rb'{"cut\u0000hidden":"x\u0000y","bad":"\ud83d\u0041"}'


@seed("string.malformed__bad-hex-then-unknown-escape")
def string_malformed():
    return rb'["\u12G4","ok\n","\q"]'


@seed("string.truncated__ends-after-backslash")
def string_truncated():
    return b'{"key":"abc\\n\\'


@seed("string.oversized__escape-expansion")
def string_oversized():
    # Each raw control byte grows to six bytes when printed.
    body = (b"\x01" * 600 + rb"\ud83d\ude00" * 60 + rb"\"\\" * 100
            + "\u20ac".encode("utf-8") * 200)
    return b'{"' + b"k" * 600 + b'":"' + body + b'"}'


# ------------------------------------------------------------- container

@seed("container.valid__empty-and-mixed-types")
def container_mixed():
    return (b'{"e":{},"a":[],"m":[null,true,false,-1,"s",{},[]],'
            b'"o":{"x":1,"y":[2,3]}}')


@seed("container.valid__nested-objects-in-arrays")
def container_nested():
    return (b'[[[]],[{"a":{"b":{"c":[{"d":{}},{"e":[[1],[2,[3]]]}]}}}],'
            b'{"f":[{"g":null},{"h":"i"}]}]')


@seed("container.boundary__depth-at-nesting-limit")
def container_depth():
    # The innermost object sits exactly at the deepest accepted level.
    arrays = NESTING_LIMIT - 1
    return b"[" * arrays + b"{}" + b"]" * arrays


@seed("container.semantic__duplicate-and-empty-names")
def container_duplicates():
    return (b'{"a":1,"a":[2],"A":{"a":3,"a":null},"":4,"":{"":5},'
            b'"__proto__":6}')


@seed("container.malformed__nested-trailing-comma")
def container_malformed():
    return b'{"a":[{},[1,2]],"b":{"c":"d","e":[3],}}'


@seed("container.truncated__cut-after-colon")
def container_truncated():
    return b'[{"a":[1,{"b":"c"}]},{"d":[[],{"e":'


@seed("container.oversized__many-small-members")
def container_oversized():
    members = []
    for i in range(250):
        value = (b"[]", b"{}", b"null", b"[0]", b'"v"')[i % 5]
        members.append(b'"k%d":%s' % (i, value))
    return b"{" + b",".join(members) + b"}"


# ---------------------------------------------------------------- layout
# The harness runs cJSON_Minify only after a successful parse. Comments
# therefore follow a complete value, which is accepted whenever
# require_termination is off.

@seed("layout.valid__whitespace-around-every-token")
def layout_whitespace():
    # cJSON skips every byte up to 0x20, not only the JSON whitespace.
    return (b' \t\r\n{ \n"a"\t:\r\n[ true\t, false\n,\x0b null \x01] ,'
            b'\r"b c" : { } , "d" : [ \n ] }\r\n\t ')


@seed("layout.valid__byte-order-mark-and-literals")
def layout_bom():
    return BOM + b' [null,true,false,{"t":true,"f":false,"n":null}]'


@seed("layout.valid__trailing-line-comments")
def layout_line_comments():
    return (b'{"a": true} // first "quoted" /* not a block\r\n'
            b'  // second // nested\n [ 1 , 2 ] // no newline at end')


@seed("layout.valid__trailing-block-comments")
def layout_block_comments():
    return (b'["http://x/*y*/", "q\\" // z"] /* one\n * two ** / "\n **/'
            b' { "b" : /* inner // line */ null }')


@seed("layout.boundary__shortest-text-with-bom")
def layout_short_bom():
    # With the NUL this is five bytes, the minimum for the BOM check.
    return BOM + b"7"


@seed("layout.boundary__empty-comments")
def layout_empty_comments():
    return b"[]/**///\n/***/ //\n"


@seed("layout.semantic__escaped-backslash-before-quote")
def layout_backslash_quote():
    # The parser ends the first string at the quote, while cJSON_Minify
    # can read the last backslash and the quote as an escaped quote.
    return rb'{"path":"C:\\","next":" /* text */ // more ","z": [ 1 ]}'


@seed("layout.malformed__lone-slashes-after-value")
def layout_lone_slash():
    return b"[ true ] / 1 /x/ * / \t/"


@seed("layout.truncated__cut-in-block-comment")
def layout_truncated():
    return b'{"a": [ null, true ]} /* comment cut before its end *'


@seed("layout.oversized__long-whitespace-and-comments")
def layout_oversized():
    return (b" \t\r\n" * 200 + b"[" + b" " * 500 + b"false"
            + b"\n" * 300 + b"]" + b"/*" + b"* /" * 300 + b"*/"
            + b"//" + b"/" * 500 + b"\n" + b"// c\n" * 60)


def main():
    if len(sys.argv) != 2:
        print("usage: generate_seeds.py OUTPUT_DIR", file=sys.stderr)
        return 2
    out_dir = sys.argv[1]
    written = 0
    for name, build in SEEDS:
        try:
            data = build()
            if len(data) >= 64 * 1024 - 5:
                raise ValueError("seed is too large")
            with open(os.path.join(out_dir, name), "wb") as handle:
                handle.write(data)
            written += 1
        except Exception as exc:
            print(f"{name}: {exc!r}", file=sys.stderr)
    print(f"wrote {written} of {len(SEEDS)} seeds")
    return 0 if written else 1


if __name__ == "__main__":
    sys.exit(main())
```