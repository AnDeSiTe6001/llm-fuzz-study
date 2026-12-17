```python
"""Generate deterministic cJSON seed files (JSON text only) into sys.argv[1]."""
import os
import sys

SEEDS = []


def seed(name):
    """Register a builder function under the output file name."""
    def register(func):
        SEEDS.append((name, func))
        return func
    return register


# --------------------------------------------------------------------------
# number
# --------------------------------------------------------------------------

@seed("number.valid__exponent-forms")
def number_exponent_forms():
    return b"[1E+2,-2.5e-3,6e5,-0.0,0e0,1.25E10,-7]"


@seed("number.valid__needs-17-digits")
def number_17_digits():
    # 15 significant digits do not round-trip, so printing falls back to %1.17g.
    return (b"[0.30000000000000004,3.1415926535897931,"
            b"-1.7976931348623157e308,9007199254740993]")


@seed("number.boundary__int32-saturation-edges")
def number_int32_edges():
    # valueint saturates at INT_MAX and INT_MIN.
    values = [0, 1, 2**31 - 2, 2**31 - 1, 2**31,
              -(2**31) + 1, -(2**31), -(2**31) - 1]
    return b"[" + b",".join(str(v).encode() for v in values) + b"]"


@seed("number.semantic__double-overflow-underflow")
def number_out_of_range():
    # Infinity is printed as null; the tiny values become zero or subnormal.
    return b'{"inf":1e999,"ninf":-1e999,"zero":1e-400,"sub":4.9e-324}'


@seed("number.malformed__lenient-strtod-forms")
def number_lenient():
    # Not JSON numbers, but strtod consumes every one of them completely.
    return b"[01,-.5,2.,-007.50,00]"


@seed("number.truncated__cut-after-exponent-letter")
def number_truncated():
    return b'{"n":[10,-2.5e'


@seed("number.oversized__thousand-digit-fraction")
def number_oversized():
    # Much longer than the 64-byte buffer used by many cJSON versions.
    return b"[-3." + b"1415926535" * 100 + b"e-5]"


# --------------------------------------------------------------------------
# string
# --------------------------------------------------------------------------

@seed("string.valid__all-short-escapes")
def string_short_escapes():
    return br'{"k\"\\\/\b\f\n\r\t":"\"\\\/\b\f\n\r\t end"}'


@seed("string.valid__surrogate-pairs")
def string_surrogate_pairs():
    return br'["\ud83d\ude00","\uD834\uDD1E x","a\udbff\udfffz"]'


@seed("string.valid__raw-utf8-widths")
def string_raw_utf8():
    text = "\u00e9 \u20ac \u4e2d \U0001f600"
    return ('{"' + text + '":"' + text + '"}').encode("utf-8")


@seed("string.valid__unicode-escaped-controls")
def string_escaped_controls():
    # Decoded control bytes are printed again as \u00xx or short escapes.
    return br'["\u0001\u001f\u000b","\u0008\u0009\u000A\u000C\u000d","\u0022\u005C"]'


@seed("string.boundary__utf8-length-code-points")
def string_code_point_edges():
    # Both sides of each change in UTF-8 length and of the surrogate range.
    return (br'["","\u0001","\u007f","\u0080","\u07ff","\u0800",'
            br'"\ud7ff","\ue000","\uffff","\ud800\udc00","\udbff\udfff"]')


@seed("string.boundary__print-buffer-256-plus-one")
def string_print_buffer():
    # cJSON_Print starts with 256 bytes: 252 characters fit, 253 force growth.
    return b'"' + b"A" * 253 + b'"'


@seed("string.semantic__high-surrogate-without-low")
def string_lone_surrogate():
    return br'["ok","\ud83d\u0041"]'


@seed("string.malformed__non-hex-unicode-digits")
def string_bad_hex():
    return br'{"a":"x\u12G4tail","b":"\uzzzz"}'


@seed("string.truncated__cut-after-backslash")
def string_truncated():
    return b'{"key":"abc\\n def\\'


@seed("string.oversized__expanding-control-bytes")
def string_oversized():
    # Each raw 0x01 or 0x1f byte grows to six bytes when printed.
    return b'["' + b"\x01\x1fab\\\"\\n" * 400 + b'"]'


# --------------------------------------------------------------------------
# container
# --------------------------------------------------------------------------

@seed("container.valid__empty-and-mixed")
def container_mixed():
    return (b'{"a":[],"b":{},"c":[{},[],[[]],null,true,false,-1,"s"],'
            b'"d":{"e":{}}}')


@seed("container.valid__nested-object-siblings")
def container_siblings():
    return (b'[{"id":1,"sub":{"x":{"y":{"z":[1,2,3]},"w":0},"v":"t"}},'
            b'{"id":2,"sub":{"x":null}},[[1,[2,[3]]],4]]')


@seed("container.boundary__nesting-limit-1000")
def container_nesting_limit():
    # CJSON_NESTING_LIMIT is 1000, so this is the deepest accepted input.
    depth = 1000
    return b"[" * depth + b"0" + b"]" * depth


@seed("container.semantic__duplicate-and-empty-names")
def container_duplicates():
    return b'{"a":1,"a":2,"A":3,"":4,"":{"a":5,"a":[]}}'


@seed("container.malformed__mismatched-closer")
def container_mismatched():
    return b'{"list":[1,{"k":"v"}],"x":[2,3}}'


@seed("container.truncated__cut-after-colon")
def container_truncated():
    return b'{"a":{"b":[1,2,{"c":'


@seed("container.oversized__wide-object")
def container_oversized():
    members = [b'"k%d":%d' % (i, i % 10) for i in range(1200)]
    return b"{" + b",".join(members) + b"}"


# --------------------------------------------------------------------------
# layout
#
# The target minifies only after a successful parse. Comments therefore come
# after the first value, which is accepted when termination is not required.
# --------------------------------------------------------------------------

@seed("layout.valid__bom-and-all-whitespace")
def layout_bom_whitespace():
    return (b'\xef\xbb\xbf \t\r\n{ \t"a"\r\n:\t[ 1 ,\n2\t] , '
            b'"b" : { } }\r\n\t ')


@seed("layout.valid__spaced-literals")
def layout_literals():
    return b"[ null ,\ttrue\r\n, false\n,[null,true,false] ]"


@seed("layout.valid__line-comments-after-value")
def layout_line_comments():
    return (b'{"a": 1} // first "quoted" note\n'
            b' [ 2 , 3 ] // second /* not a block\r\n "tail  text"')


@seed("layout.valid__block-comments-after-value")
def layout_block_comments():
    return (b'[ 1, 2 ] /* one\n * two ** / "x" // three\n **/ '
            b'{ "k" : "a \\" b" } /* four */ true')


@seed("layout.boundary__empty-comments-and-final-slash")
def layout_empty_comments():
    return b"1/**/ 2/***/ 3//\n4 / 5/*/ 6 */ 7 /"


@seed("layout.boundary__bom-with-one-byte-value")
def layout_bom_minimum():
    # Shortest input for which the byte order mark check can read far enough.
    return b"\xef\xbb\xbf0"


@seed("layout.semantic__comment-markers-in-strings")
def layout_markers_in_strings():
    # The escaped backslash before a quote is ambiguous to a simple scanner.
    return (br'{"url": "http://h/*p*/", "q": "\"//\"", '
            br'"dir": "c:\\", "next": " /* kept */ "}')


@seed("layout.malformed__comment-inside-array")
def layout_comment_inside():
    return b"[null, true, /* c */ false]"


@seed("layout.truncated__unclosed-block-comment")
def layout_truncated():
    return b'{"a": [1, 2]} /* never closed *'


@seed("layout.oversized__long-whitespace-and-comment")
def layout_oversized():
    return (b" \t\r\n" * 300 + b'{"a"' + b" " * 500 + b":1}"
            + b"/*" + b"* / " * 300 + b"*/" + b"\n\t" * 100 + b"[ 2 ]")


def main():
    if len(sys.argv) != 2:
        print("usage: generate_seeds.py OUTPUT_DIRECTORY", file=sys.stderr)
        return 2
    out_dir = sys.argv[1]
    written = 0
    for name, build in SEEDS:
        try:
            data = build()
            if not data:
                raise ValueError("seed is empty")
            if b"\0" in data:
                raise ValueError("seed contains a NUL byte")
            if len(data) >= 64 * 1024:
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