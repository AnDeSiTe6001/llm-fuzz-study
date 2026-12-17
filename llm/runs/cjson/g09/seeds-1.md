```python
"""Generate cJSON fuzzing seeds. Usage: gen.py <existing-empty-directory>

Each seed is only the JSON text; option bytes and the final NUL are added later.

The harness only calls cJSON_Minify after a successful parse, and the parser
itself rejects comments. Seeds aimed at the comment code therefore put a
complete root value first and the comments after it, which the parser accepts
when require_termination is 0.
"""
import os
import sys

SEEDS = []
MAX_SIZE = 64 * 1024 - 5  # room for four option bytes and the NUL


def seed(name):
    def register(func):
        SEEDS.append((name, func))
        return func
    return register


# ---------------------------------------------------------------- number

@seed("number.valid__negative-exponent")
def number_valid_exponent():
    return b"[-1.5e-7,2E+3,6.25e2,-0.0078125]"


@seed("number.valid__seventeen-digit-precision")
def number_valid_precision():
    # 0.1 survives %1.15g; the others need the %1.17g fallback when printed.
    return b"[0.1,0.30000000000000004,1.7976931348623157e308,2.2250738585072014e-308]"


@seed("number.boundary__int-saturation")
def number_boundary_int():
    top = 2**31 - 1
    low = -(2**31)
    values = [0, 1, -1, top - 1, top, top + 1, low + 1, low, low - 1]
    return ("[" + ",".join(str(v) for v in values) + "]").encode("ascii")


@seed("number.semantic__double-overflow-underflow")
def number_semantic_range():
    # Infinity is printed as null; the others collapse to zero or drop zeros.
    return b'{"inf":1e309,"ninf":-1e309,"tiny":1e-400,"negzero":-0,"octal":007}'


@seed("number.malformed__sign-and-exponent-without-digits")
def number_malformed():
    # Every character is in the number alphabet, but strtod converts nothing.
    return b"[12.5,-+e.E]"


@seed("number.truncated__cut-in-exponent")
def number_truncated():
    full = b'{"a":[1.25,-6.02e+23]}'
    return full[:full.index(b"e+") + 2]


@seed("number.oversized__two-thousand-digits")
def number_oversized():
    # Far beyond the 64-byte number buffer used by older versions.
    return b"-3." + b"1415926535" * 200


# ---------------------------------------------------------------- string

@seed("string.valid__all-short-escapes")
def string_valid_escapes():
    return rb'{"k\"\\\/":"\b\f\n\r\t\"\\\/ end"}'


@seed("string.valid__surrogate-pair-escapes")
def string_valid_surrogates():
    return rb'["\uD83D\uDE00","x\ud834\udd1ey","\u0041\u00e9\u20AC"]'


@seed("string.valid__raw-utf8-widths")
def string_valid_utf8():
    text = "A\u00e9\u20ac\U0001f600"
    return ('{"' + text + '":"' + text[::-1] + '"}').encode("utf-8")


@seed("string.valid__raw-control-characters")
def string_valid_control():
    # Accepted by cJSON, then printed as short escapes or \u00XX.
    return b'["' + bytes(range(1, 32)) + b'\x7f"]'


@seed("string.boundary__utf8-length-thresholds")
def string_boundary_codepoints():
    units = [0x0001, 0x007F, 0x0080, 0x07FF, 0x0800, 0xD7FF, 0xE000, 0xFFFF]
    items = ['"\\u%04x"' % unit for unit in units]
    items += [r'"\ud800\udc00"', r'"\udbff\udfff"', r'"\u0000after"', '""']
    return ("[" + ",".join(items) + "]").encode("ascii")


@seed("string.boundary__fills-256-byte-print-buffer")
def string_boundary_print_buffer():
    # Quotes, NUL and the extra byte asked for by ensure() bring 252 to 256.
    return b'"' + b"p" * 252 + b'"'


@seed("string.semantic__high-surrogate-without-low")
def string_semantic():
    return rb'{"good":"\ud83d\ude00","bad":"\ud83d\u0041"}'


@seed("string.malformed__short-unicode-escape")
def string_malformed():
    # The closing quote arrives before four hex digits are available.
    return rb'["fine","abc\u12"]'


@seed("string.truncated__ends-on-backslash")
def string_truncated():
    full = rb'{"key":"tail\\more"}'
    return full[:full.index(b"\\") + 1]


@seed("string.oversized__output-expansion")
def string_oversized():
    # Raw control bytes grow sixfold in the output and force reallocations.
    return b'{"big":"' + (b"\x01\x1f\\n\\u00e9" + b"z" * 8) * 600 + b'"}'


# ---------------------------------------------------------------- container

@seed("container.valid__empty-containers-nested")
def container_valid_empty():
    return b'[[],{},[[]],[{}],{"a":[]},{"b":{}},{"":{"":[]}}]'


@seed("container.valid__mixed-types-object")
def container_valid_mixed():
    return (b'{"id":7,"tags":["x","y"],"on":true,"off":false,"none":null,'
            b'"pos":{"lat":1.5,"lon":-2.25},"rows":[[1,2],[3,[4,{"z":5}]]]}')


@seed("container.boundary__nesting-limit-1000")
def container_boundary():
    # CJSON_NESTING_LIMIT is 1000: this is accepted, one more level is not.
    return b"[" * 1000 + b"]" * 1000


@seed("container.semantic__duplicate-and-case-variant-names")
def container_semantic():
    return b'{"key":1,"key":[2],"KEY":{"key":3},"":4,"":null}'


@seed("container.malformed__non-string-name")
def container_malformed():
    # Fails after a subtree exists, so the cleanup path has work to do.
    return b'{"a":[{"b":[1,"s"]}],2:3}'


@seed("container.truncated__after-comma-in-nested-array")
def container_truncated():
    full = b'{"a":{"b":[1,"two",{"c":null},[4]]}}'
    return full[:full.index(b",[4]") + 1]


@seed("container.oversized__wide-object-of-arrays")
def container_oversized():
    members = ['"k%d":[%d,{"v":%d}]' % (i, i, -i) for i in range(500)]
    return ("{" + ",".join(members) + "}").encode("ascii")


# ---------------------------------------------------------------- layout

@seed("layout.valid__byte-order-mark")
def layout_valid_bom():
    return b'\xef\xbb\xbf{"bom":true}'


@seed("layout.valid__whitespace-around-every-token")
def layout_valid_whitespace():
    tokens = [b"{", b'"a"', b":", b"[", b"true", b",", b"false", b",",
              b"null", b"]", b",", b'"b"', b":", b"{", b"}", b"}"]
    spaces = [b" ", b"\t", b"\r\n", b"\n  "]
    out = bytearray(b"\n")
    for index, token in enumerate(tokens):
        out += token + spaces[index % len(spaces)]
    return bytes(out)


@seed("layout.valid__line-comments-after-root")
def layout_valid_line_comment():
    return b'{"a":1} // first "quoted" /* not a block\n[ 2 , 3 ] // second\r\n true'


@seed("layout.valid__block-comment-after-root")
def layout_valid_block_comment():
    return b'[1, 2] /* stars ** and / slash\n // inner **/ { "b" : "c d" }'


@seed("layout.boundary__empty-comments-to-end")
def layout_boundary_comments():
    # Empty block comments, then a line comment with no text and no newline.
    return b"[]/**//***///"


@seed("layout.boundary__literal-then-whitespace-to-end")
def layout_boundary_whitespace():
    # Whitespace skipping runs through the NUL and must step back by one.
    return b"null \t\r\n"


@seed("layout.semantic__comment-markers-in-strings")
def layout_semantic():
    return rb'{ "url" : "http://h/*no*/" , "q" : "a\" // b\\" , "/*" : "*/" }'


@seed("layout.malformed__lone-slashes-after-root")
def layout_malformed():
    return b'{"a": 1} / 2 /x "s p" * / /'


@seed("layout.truncated__unclosed-block-comment")
def layout_truncated():
    full = b'[1, "x"] /* never closed */'
    return full[:-1]


@seed("layout.oversized__long-whitespace-and-comments")
def layout_oversized():
    return (b" \t\r\n" * 700 + b"[false" + b" " * 1000 + b"]"
            + b"/*" + b"* " * 1000 + b"*/" + b"//" + b"/" * 1000
            + b"\n" + b'"t \\" u"')


def main():
    if len(sys.argv) != 2:
        print("usage: gen.py <output-directory>", file=sys.stderr)
        return 2
    out_dir = sys.argv[1]
    written = 0
    for name, build in SEEDS:
        try:
            data = build()
            if not data:
                raise ValueError("empty seed")
            if b"\0" in data:
                raise ValueError("NUL byte would end the text early")
            if len(data) > MAX_SIZE:
                raise ValueError("seed too large")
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