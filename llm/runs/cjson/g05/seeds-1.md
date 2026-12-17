```python
#!/usr/bin/env python3
"""Generate seed files for the cJSON libFuzzer target.

Each seed holds only the JSON text. The four option bytes and the final NUL
are added afterwards, so no seed contains a raw NUL byte.
"""

import os
import sys

SEEDS = []


def seed(name):
    """Register a builder function under its output file name."""
    def register(func):
        SEEDS.append((name, func))
        return func
    return register


# --------------------------------------------------------------------------
# number
# --------------------------------------------------------------------------

@seed("number.valid__negative-exponent")
def number_valid_exponents():
    # Signs, upper and lower case exponents, and negative zero.
    return b'[-1.5e-7,2E+3,-0,-0.0,6.02e23,12e0,-9E-1]'


@seed("number.valid__seventeen-digit-precision")
def number_valid_precision():
    # 15 digits do not round-trip here, so printing retries with 17 digits.
    return (b'{"sum":0.30000000000000004,"pi":3.141592653589793,'
            b'"third":0.3333333333333333,"short":0.1}')


@seed("number.boundary__int32-saturation")
def number_boundary_int():
    # valueint saturates at INT_MAX and INT_MIN.
    return (b'[0,1,2147483646,2147483647,2147483648,'
            b'-2147483647,-2147483648,-2147483649]')


@seed("number.semantic__double-overflow-underflow")
def number_semantic_range():
    # strtod gives infinity, which is printed as null; the rest underflow.
    return b'[1e999,-1e999,1e-999,1.7976931348623157e308,5e-324]'


@seed("number.malformed__double-minus")
def number_malformed():
    # All characters are collected as a number, but strtod converts none.
    return b'{"ok":1.5,"bad":[7,--1]}'


@seed("number.truncated__exponent-sign")
def number_truncated():
    return b'{"a":[10,-2.5e+'


@seed("number.oversized__long-digits")
def number_oversized():
    # Far longer than a 64-byte number buffer, yet finite in value.
    return (b'[' + b'1234567890' * 30 + b'.' + b'9876543210' * 100
            + b'e-290,1]')


# --------------------------------------------------------------------------
# string
# --------------------------------------------------------------------------

@seed("string.valid__simple-escapes")
def string_valid_simple():
    # Every two-character escape, in a name as well as in values.
    return (br'{"k\"\\\/\b\f\n\r\t":"\"\\\/\b\f\n\r\t",'
            br'"mix":"a\tb\\c\/d\"e"}')


@seed("string.valid__unicode-escape-widths")
def string_valid_unicode():
    # Both sides of each UTF-8 length change, with mixed-case hex digits.
    return (br'["\u0041\u007f","\u0080\u07FF","\u0800\uFfFd",'
            br'"\uD7ff\uE000","\u20aC"]')


@seed("string.valid__surrogate-pairs")
def string_valid_surrogates():
    # First pair, last pair and an ordinary one: four-byte UTF-8 output.
    return br'{"\ud83d\ude00":"\uD800\uDC00x\uDBFF\uDFFF"}'


@seed("string.valid__raw-utf8-and-controls")
def string_valid_raw():
    # cJSON accepts raw control characters and prints them as \u00XX.
    text = "\u00e9\u20ac\U0001f600".encode("utf-8")
    return b'["' + text + b'","\x01\x02\x1f\x7f","\t\n\r\x08\x0c"]'


@seed("string.boundary__empty-and-one-char")
def string_boundary_short():
    return b'{"":"","a":"b","c":""}'


@seed("string.boundary__print-buffer-plus-one")
def string_boundary_print_buffer():
    # cJSON_Print starts with 256 bytes. A root string of length n asks for
    # n + 4, so 252 fits exactly and 253 is the first that must grow.
    return b'"' + b'A' * 253 + b'"'


@seed("string.semantic__high-surrogate-without-low")
def string_semantic():
    # Two well-formed escapes, but the second is not a low surrogate.
    return br'["ok","\ud83d\u0041"]'


@seed("string.malformed__bad-hex-and-escape")
def string_malformed():
    # A bad hex digit first, then an unknown escape letter.
    return br'["\u12G4","tail\q"]'


@seed("string.truncated__after-backslash")
def string_truncated():
    # The escape skip in the closing-quote scan steps over the terminator.
    return b'{"key":"ab\\'


@seed("string.oversized__expanding-escapes")
def string_oversized():
    # Raw control characters grow sixfold when printed.
    unit = b'\x01\x1f' + br'\n\"\u00e9' + b'z'
    return b'{"big":"' + unit * 300 + b'"}'


# --------------------------------------------------------------------------
# container
# --------------------------------------------------------------------------

@seed("container.valid__empty-containers")
def container_valid_empty():
    return b'{"a":[],"b":{},"c":[[],{},[[]]],"d":[{}],"e":{"f":{}}}'


@seed("container.valid__mixed-records")
def container_valid_mixed():
    # All value types at several depths, for the formatted printer.
    return (b'{"id":7,"tags":["x","y"],"pos":{"lat":-1.25,"lon":3},'
            b'"rows":[{"on":true,"v":null},{"on":false,"v":[1,[2,[3]]]}],'
            b'"end":"z"}')


@seed("container.boundary__nesting-limit-1000")
def container_boundary():
    # CJSON_NESTING_LIMIT is 1000: this depth is the last one accepted.
    openers = []
    closers = []
    for level in range(1000):
        if level % 2 == 0:
            openers.append(b'[')
            closers.append(b']')
        else:
            openers.append(b'{"k":')
            closers.append(b'}')
    return b''.join(openers) + b'0' + b''.join(reversed(closers))


@seed("container.semantic__duplicate-names")
def container_semantic():
    # Exact duplicates and names that differ only in case.
    return b'{"a":1,"a":[2],"A":{"b":null,"b":true,"B":false},"a":"last"}'


@seed("container.malformed__missing-colon")
def container_malformed():
    # Fails after siblings were built, so a partial tree must be freed.
    return b'{"list":[1,{"x":"y"}],"obj":{"j":4,"k" 5}}'


@seed("container.truncated__after-colon")
def container_truncated():
    return b'{"a":[1,{"b":[true,{"c":'


@seed("container.oversized__wide-array-and-object")
def container_oversized():
    items = b','.join(b'%d' % (i % 10) for i in range(800))
    members = b','.join(b'"k%d":%d' % (i, i) for i in range(150))
    return b'{"arr":[' + items + b'],"obj":{' + members + b'}}'


# --------------------------------------------------------------------------
# layout
#
# The target calls cJSON_Minify only if parsing succeeded, and the parser
# rejects comments. Comments therefore follow a complete root value, which is
# accepted when require_termination is 0.
# --------------------------------------------------------------------------

@seed("layout.valid__bom-whitespace-literals")
def layout_valid_bom():
    return (b'\xef\xbb\xbf \r\n\t{ "t" : true ,\r\n\t"f" : false ,\n'
            b' "n" : [ null , true ]\t}\r\n ')


@seed("layout.valid__line-comment")
def layout_valid_line_comment():
    # Minify resumes after the newline and compacts the text that follows.
    return b'{"a": 1} // note "quoted" /* not a block\n [ 2 , 3 ]\n'


@seed("layout.valid__block-comment")
def layout_valid_block_comment():
    # Stars and slashes that do not close the comment, and a lone slash.
    return b'[true] /* a ** / * // "\n * b **/ { "b" : false } / 1'


@seed("layout.valid__comment-markers-in-strings")
def layout_valid_strings():
    # Minify must copy strings unchanged, including escaped quotes.
    return (br'{ "url" : "http://h/*keep*/" , "q" : "a \" // b" ,'
            br' "s" : "  two  spaces  " }')


@seed("layout.boundary__shortest-comments")
def layout_boundary_comments():
    # Empty block, one-star block, empty line, then // at the very end.
    return b'0/**//***///\n//'


@seed("layout.boundary__bom-plus-one-byte")
def layout_boundary_bom():
    # The shortest text for which the byte order mark is recognised.
    return b'\xef\xbb\xbf0'


@seed("layout.semantic__names-differ-by-whitespace")
def layout_semantic():
    # Names that look alike: spaces, an inner byte order mark, literals.
    return (b'{"a":1," a":2,"a ":3,"\xef\xbb\xbfa":4,'
            b'"null":null,"true":false,"false":"true"}')


@seed("layout.malformed__control-chars-as-whitespace")
def layout_malformed():
    # Not JSON whitespace, but cJSON skips every byte up to 0x20.
    return b'\x01[\x02true\x0b,\x0cfalse\x1f,\x7fnull]'


@seed("layout.truncated__unclosed-block-comment")
def layout_truncated():
    # Minify has to stop at the terminator while looking for the close.
    return b'[null, 1] /* never closed *'


@seed("layout.oversized__long-whitespace-and-comment")
def layout_oversized():
    return (b'[' + b' \t\r\n' * 300 + b'1' + b'\n' * 300 + b',2]'
            + b'/*' + b'* /' * 400 + b'*/' + b' ' * 200 + b'//'
            + b'c' * 300 + b'\n3')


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
            if b'\x00' in data:
                raise ValueError("seed contains a NUL byte")
            if len(data) >= 64 * 1024 - 5:
                raise ValueError("seed is too large")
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