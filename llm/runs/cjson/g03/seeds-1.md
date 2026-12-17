```python
#!/usr/bin/env python3
"""Generate seed files for fuzzing cJSON.

Each file holds only the JSON text. The four option bytes and the final NUL
are added later, so no seed contains a raw NUL byte.

The target calls cJSON_Minify only after a successful parse, and the parser
rejects comments inside a value. Comment seeds therefore put the comments after
a complete root value, which parses when require_termination is off.
"""

import os
import sys

SEEDS = []


def seed(name):
    """Register a function that builds the bytes of one seed."""
    def register(func):
        SEEDS.append((name, func))
        return func
    return register


# --------------------------------------------------------------------------
# number
# --------------------------------------------------------------------------

@seed("number.valid__signed-exponents")
def number_signed_exponents():
    return b"[1E+2,-2.5e-3,6e0,-0,-0.0,12.5E1]"


@seed("number.valid__print-precision-fallback")
def number_print_precision():
    # 0.1 survives printing with 15 digits; the others need 17 digits.
    return b"[0.1,0.30000000000000004,-1.2345678901234567e-7,3.141592653589793]"


@seed("number.boundary__int-saturation")
def number_int_saturation():
    # valueint saturates at INT_MAX and INT_MIN.
    return (b"[0,1,2147483646,2147483647,2147483648,"
            b"-2147483647,-2147483648,-2147483649]")


@seed("number.semantic__double-overflow-underflow")
def number_double_range():
    # Infinities are printed as null; the small values underflow.
    return b"[1e999,-1e999,1e-999,1.7976931348623157e308,4.9e-324]"


@seed("number.malformed__partly-consumed-by-strtod")
def number_partial_strtod():
    # strtod takes the first four, then stops at the "e" of the last one.
    return b"[007,-01,1.,2.E3,1.5e+-2]"


@seed("number.truncated__lone-minus")
def number_lone_minus():
    # strtod makes no progress at all.
    return b'{"n":[1.5,-'


@seed("number.oversized__digit-runs-past-64-bytes")
def number_long_digits():
    # Older versions copy numbers to a 64-byte buffer, newer ones allocate.
    fits = b"1." + b"3" * 61
    over = b"1." + b"3" * 62
    huge = b"9" * 300 + b"." + b"7" * 99
    return b"[" + b",".join([fits, over, huge]) + b"]"


# --------------------------------------------------------------------------
# string
# --------------------------------------------------------------------------

@seed("string.valid__simple-escapes-in-key-and-value")
def string_simple_escapes():
    return rb'{"k\"\\\/\t":"\"\\\/\b\f\n\r\t"}'


@seed("string.valid__surrogate-pairs")
def string_surrogate_pairs():
    return rb'["\uD83D\uDE00","\ud834\udd1e","x\uDbFf\uDc01y"]'


@seed("string.valid__raw-utf8")
def string_raw_utf8():
    text = "\u00e9 \u20ac \u65e5\u672c \U0001f600"
    return b'{"' + "\u00fc".encode("utf-8") + b'":"' + text.encode("utf-8") + b'"}'


@seed("string.valid__raw-control-characters")
def string_raw_controls():
    # cJSON accepts these and prints most of them as \u00XX.
    return b'"' + bytes(range(1, 32)) + b'\x7f"'


@seed("string.boundary__utf8-length-steps")
def string_utf8_steps():
    # Code points on both sides of each change in UTF-8 length.
    return (rb'["\u0001\u007f","\u0080\u07FF","\u0800\uD7FF",'
            rb'"\uE000\uFFFF","\uD800\uDC00\uDBFF\uDFFF"]')


@seed("string.boundary__print-buffer-first-growth")
def string_print_buffer():
    # The default print buffer has 256 bytes. A root string needs its length
    # plus 4, so 253 characters is the first length that forces it to grow.
    return b'"' + b"A" * 253 + b'"'


@seed("string.semantic__high-surrogate-without-low")
def string_lone_surrogate():
    return rb'["ok","\uD800\u0041"]'


@seed("string.malformed__short-second-surrogate")
def string_short_surrogate():
    # The closing quote comes before the second \uXXXX is complete.
    return rb'{"k":"\u00e9\uD83D\uDE"}'


@seed("string.truncated__ends-after-backslash")
def string_ends_after_backslash():
    # The scan for the closing quote skips two bytes at the last backslash.
    return b'["abc","de\\'


@seed("string.oversized__output-expands-sixfold")
def string_output_expands():
    # Each raw 0x1f byte is printed as six bytes.
    body = b"\x1f" * 1500 + rb"\n" * 400 + rb"\u00e9" * 150
    return b'"' + body + b'"'


# --------------------------------------------------------------------------
# container
# --------------------------------------------------------------------------

@seed("container.valid__all-types-and-empties")
def container_all_types():
    return (b'{"a":[],"o":{},"e":[[],{},[[]]],"n":null,"t":true,'
            b'"f":false,"i":7,"d":1.5,"s":"x","":0}')


@seed("container.valid__alternating-nesting")
def container_alternating():
    levels = 12
    return b'[{"k":' * levels + b"[1,2]" + b'},"s"]' * levels


@seed("container.boundary__nesting-limit-1000")
def container_nesting_limit():
    # CJSON_NESTING_LIMIT is 1000: this depth passes and one more level fails.
    return b"[" * 1000 + b"]" * 1000


@seed("container.semantic__duplicate-names")
def container_duplicate_names():
    return b'{"a":1,"a":{"a":2,"A":3},"A":[4],"":5,"":6}'


@seed("container.malformed__missing-colon")
def container_missing_colon():
    # Fails after a subtree was built, so the partial tree must be freed.
    return b'{"a":[1,{"b":"c"}],"d" 1}'


@seed("container.truncated__after-object-comma")
def container_after_comma():
    return b'{"a":[1,{"b":"c"}],"d":{"e":null},'


@seed("container.oversized__wide-object")
def container_wide_object():
    values = [b"0", b'"v"', b"[]", b"{}", b"true", b"null"]
    members = [
        b'"k%d":%s' % (index, values[index % len(values)])
        for index in range(350)
    ]
    return b"{" + b",".join(members) + b"}"


# --------------------------------------------------------------------------
# layout
# --------------------------------------------------------------------------

@seed("layout.valid__bom-whitespace-literals")
def layout_bom_whitespace():
    return (b"\xef\xbb\xbf \t\r\n{ \"a\" : [ true , false ,\tnull ] ,\r\n"
            b" \"b\" : { } , \"c\" : [ ] } \r\n\t ")


@seed("layout.valid__line-comments-after-root")
def layout_line_comments():
    # The last comment ends at the end of the input, without a newline.
    return b'{"a":1} // one\n{ "b" : 2 } //\n[ 3 ] // last'


@seed("layout.valid__block-comments-after-root")
def layout_block_comments():
    return b'[1] /* a * b ** / c\n // d **/ [ 2 ] /**/ "s" /***/ 3'


@seed("layout.valid__comment-markers-in-strings")
def layout_markers_in_strings():
    return (rb'{ "url" : "http://host/*path*/" , '
            rb'"q" : "say \"hi // there\" /* now" }')


@seed("layout.boundary__control-bytes-as-whitespace")
def layout_control_whitespace():
    # The parser skips every byte up to and including 0x20.
    return b"\x01[\x1f1\x20,\x0b2\x0c,\x08{\x02\"a\"\x03:\x043\x05}\x06]\x07"


@seed("layout.boundary__bom-with-one-byte-value")
def layout_bom_minimum():
    # Shortest input for which the byte order mark check can read far enough.
    return b"\xef\xbb\xbf0"


@seed("layout.semantic__escaped-backslash-before-quote")
def layout_escaped_backslash():
    # cJSON_Minify can take the second backslash and the quote for an escaped
    # quote. It then loses track of which text is inside a string.
    return rb'["a\\", "b // c" , "d /* e" , "f\\\\" ]'


@seed("layout.malformed__lone-slash-and-open-comment")
def layout_open_comment():
    return b"[1, 2] / 3 /* never closed *"


@seed("layout.truncated__inside-literal")
def layout_inside_literal():
    return b"[ null , true , fals"


@seed("layout.oversized__long-whitespace-and-comments")
def layout_long_runs():
    blank = b" \t\r\n" * 200
    return (b"[" + blank + b"1" + blank + b"," + blank + b"2" + blank + b"]"
            + b"/*" + b"* " * 200 + b"*/"
            + b"//" + b"/" * 300 + b"\n" + b"{ }")


# --------------------------------------------------------------------------
# output
# --------------------------------------------------------------------------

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
            if b"\x00" in data:
                raise ValueError("seed contains a NUL byte")
            if len(data) >= 64 * 1024 - 5:
                raise ValueError("seed is too large")
            with open(os.path.join(out_dir, name), "wb") as handle:
                handle.write(data)
            written += 1
        except Exception as error:
            print(f"{name}: {error}", file=sys.stderr)

    print(f"wrote {written} of {len(SEEDS)} seeds")
    return 0 if written else 1


if __name__ == "__main__":
    sys.exit(main())
```