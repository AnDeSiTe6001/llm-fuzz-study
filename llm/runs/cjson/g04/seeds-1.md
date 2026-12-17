```python
#!/usr/bin/env python3
"""Generate seed files for fuzzing cJSON (parse, print and minify).

Each seed holds only the JSON text. The four option bytes and the final NUL
are added later, so no seed contains a NUL byte itself.
"""

import os
import sys

MAX_SIZE = 64 * 1024 - 8  # leaves room for the option bytes and the NUL
SEEDS = []


def seed(name):
    def register(func):
        SEEDS.append((name, func))
        return func
    return register


# --------------------------------------------------------------------------
# number
# --------------------------------------------------------------------------

@seed("number.valid__negative-exponent")
def number_exponents():
    # Both exponent letters, both exponent signs and a negative zero.
    return b"[-12.5e-3,2.5E+3,1e-7,-0,0.0]"


@seed("number.valid__seventeen-digit-precision")
def number_precision():
    # These do not survive "%1.15g", so the printer retries with "%1.17g".
    return b"[0.30000000000000004,3.0000000000000004,-1.2345678901234567e-100]"


@seed("number.boundary__int-saturation-limits")
def number_int_limits():
    # valueint saturates at INT_MAX and INT_MIN.
    top = 2**31 - 1
    low = -(2**31)
    values = [0, 1, top - 1, top, top + 1, low + 1, low, low - 1]
    return b"[" + b",".join(str(v).encode("ascii") for v in values) + b"]"


@seed("number.semantic__outside-double-range")
def number_out_of_range():
    # Infinity is printed as null; the last two underflow.
    return b'{"inf":1e999,"ninf":-1e999,"tiny":1e-999,"ntiny":-1e-999}'


@seed("number.malformed__no-digits-after-signs")
def number_no_conversion():
    # All characters are collected as a number, but strtod converts nothing.
    return b"[1,-+e.5]"


@seed("number.truncated__cut-in-exponent")
def number_cut_exponent():
    # strtod stops before the incomplete exponent.
    return b'{"n":[10,-1.5e+'


@seed("number.oversized__many-digits")
def number_many_digits():
    # Far longer than the 63 characters that fit a fixed 64-byte buffer.
    return b"-" + b"1234567890" * 30 + b"." + b"0987654321" * 30 + b"e-290"


# --------------------------------------------------------------------------
# string
# --------------------------------------------------------------------------

@seed("string.valid__simple-escapes")
def string_simple_escapes():
    return br'{"k\"\\\/":"\"\\\/\b\f\n\r\t"}'


@seed("string.valid__unicode-escapes-mixed-case")
def string_unicode_escapes():
    # One-, two- and three-byte UTF-8 results, with upper and lower case hex.
    return br'["\u0041\u00e9\u00E9\u20aC\uAbCd","\u001f\u0022\u005C"]'


@seed("string.valid__surrogate-pairs")
def string_surrogate_pairs():
    # First, ordinary and last code points of the supplementary planes.
    return br'["\uD800\uDC00","\ud83d\ude00","\uDBFF\uDFFF"]'


@seed("string.valid__raw-utf8-and-controls")
def string_raw_bytes():
    # cJSON accepts raw control characters and prints them as escapes.
    text = "\u00e9\u20ac\U0001f600".encode("utf-8")
    return b'["' + text + b'","' + bytes(range(1, 32)) + b'\x7f"]'


@seed("string.boundary__utf8-length-limits")
def string_code_point_limits():
    # Code points on each side of every change in UTF-8 length, the edges of
    # the surrogate range, and an escaped NUL that shortens the C string.
    return (br'["\u0001\u007F\u0080","\u07FF\u0800",'
            br'"\uD7FF\uE000\uFFFF","a\u0000b"]')


@seed("string.boundary__print-buffer-edge")
def string_print_buffer_edge():
    # Printing starts with a 256-byte buffer. In unformatted output the third
    # string starts at offset 8 and asks for exactly 256 bytes:
    # 8 (offset) + 244 (text) + 3 (quotes and NUL) + 1 (reserve).
    prefix = b'["","a",'
    length = 256 - len(prefix) - 3 - 1
    return prefix + b'"' + b"x" * length + b'","b"]'


@seed("string.semantic__high-surrogate-without-low")
def string_lone_surrogate():
    # A second escape follows, but it is not a low surrogate.
    return br'["ok","\uD83D\u0041"]'


@seed("string.malformed__bad-hex-and-unknown-escape")
def string_bad_escapes():
    return br'["\u12G4","\q"]'


@seed("string.truncated__ends-after-backslash")
def string_cut_after_backslash():
    # The backslash is the last byte before the terminating NUL.
    return br'{"key":"abc\uD83D\uDE00' + b"\\"


@seed("string.oversized__controls-expand-when-printed")
def string_expanding():
    # Every raw control byte becomes six output bytes.
    return b'{"big":"' + b"\x01" * 2000 + br"\n" * 500 + b"z" * 500 + b'"}'


# --------------------------------------------------------------------------
# container
# --------------------------------------------------------------------------

@seed("container.valid__empty-containers-nested")
def container_empty():
    return b'[[],{},[[]],[{}],{"a":[],"b":{}},{"":{"":[]}}]'


@seed("container.valid__mixed-object-tree")
def container_mixed():
    return (b'{"id":7,"tags":["x",null,true],"pos":{"x":1.5,"y":-2,'
            b'"meta":{"ok":false,"list":[{"n":1},{"n":2}]}},"end":"z"}')


@seed("container.boundary__nesting-at-limit")
def container_depth_limit():
    # CJSON_NESTING_LIMIT is 1000: this depth is accepted, one more is not.
    depth = 1000
    return b"[" * depth + b"]" * depth


@seed("container.semantic__duplicate-names")
def container_duplicates():
    return b'{"a":1,"a":{"a":2,"a":[3]},"A":4,"":5,"":null}'


@seed("container.malformed__missing-colon")
def container_missing_colon():
    # Items that were already parsed must be released on this error path.
    return b'{"a":[1,{"b":2}],"c" 3}'


@seed("container.truncated__cut-after-comma")
def container_cut():
    return b'{"a":[1,{"b":[true,"s",{"c":null},'


@seed("container.oversized__wide-array-and-object")
def container_wide():
    array = b",".join(b"%d" % (i % 10) for i in range(800))
    members = b",".join(b'"k%d":%d' % (i, i) for i in range(150))
    return b'{"array":[' + array + b'],"object":{' + members + b"}}"


# --------------------------------------------------------------------------
# layout
#
# cJSON_Minify only runs after a successful parse, and the parser rejects
# comments. Comments therefore follow a complete value, which is accepted
# whenever termination is not required.
# --------------------------------------------------------------------------

@seed("layout.valid__bom-whitespace-literals")
def layout_bom_literals():
    return (b"\xef\xbb\xbf \t\r\n[ true ,\tfalse\r\n, null ,"
            b' { "a" : true } ]\r\n\t ')


@seed("layout.valid__line-comments-after-value")
def layout_line_comments():
    return (b'{"a": 1} // first "comment"\n'
            b'[1, 2] // second /* not a block */\r\n{ "b" : 3 }')


@seed("layout.valid__block-comments-after-value")
def layout_block_comments():
    return (b'[1, 2] /* one\n two // three */ { "a" /***/ : /* * / **/ 4 }'
            b' /* "quoted" */ null')


@seed("layout.valid__comment-markers-in-strings")
def layout_markers_in_strings():
    # Minify must keep these, including the ones after an escaped quote.
    return (br'{ "url" : "http://host/a b" , "q" : "x\" // y" ,'
            br' "c" : "/* \"keep\" */" }')


@seed("layout.boundary__shortest-text-with-bom")
def layout_short_bom():
    # The BOM check needs five bytes, NUL included, so this just passes.
    return b"\xef\xbb\xbf0"


@seed("layout.boundary__zero-length-comments")
def layout_empty_comments():
    # Empty block comment, empty line comment, then a single final slash.
    return b"0/**///\n/**/ /"


@seed("layout.semantic__escaped-backslash-before-quote")
def layout_escaped_backslash():
    # Minify takes the final backslash and the quote for an escaped quote, so
    # it loses track of which parts are inside strings.
    return br'["\\", " // \\", " /* ", "end"]'


@seed("layout.malformed__misspelled-literal")
def layout_bad_literal():
    # Only the last letter of the literal is wrong.
    return b"[ true , false , nulL ]"


@seed("layout.truncated__unclosed-block-comment")
def layout_cut_comment():
    # The value parses; minify meets the end of the text after a star.
    return b'{ "a" : [1, 2] } /* never closed *'


@seed("layout.oversized__long-whitespace-and-comment")
def layout_long():
    return (b"[1" + b" \t\r\n" * 350 + b",2]"
            + b"/*" + b"* /" * 400 + b"*/"
            + b"//" + b"-" * 600 + b"\n3")


# --------------------------------------------------------------------------

def main():
    if len(sys.argv) != 2:
        print("usage: generate_seeds.py OUTPUT_DIR", file=sys.stderr)
        return 2

    out_dir = sys.argv[1]
    written = 0
    for name, func in SEEDS:
        try:
            data = func()
            if not data:
                raise ValueError("seed is empty")
            if b"\0" in data:
                raise ValueError("seed contains a NUL byte")
            if len(data) > MAX_SIZE:
                raise ValueError("seed is too large")
            with open(os.path.join(out_dir, name), "wb") as handle:
                handle.write(data)
            written += 1
        except Exception as exc:
            print(f"{name}: {exc}", file=sys.stderr)

    print(f"wrote {written} of {len(SEEDS)} seeds")
    return 0 if written else 1


if __name__ == "__main__":
    sys.exit(main())
```