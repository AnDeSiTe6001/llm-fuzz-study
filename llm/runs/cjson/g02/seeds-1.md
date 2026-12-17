```python
import json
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

@seed("number.valid__exponent-forms")
def number_exponent_forms():
    return b"[1e3,2E+5,-7.25e-3,0.0,-12,6.02214076E23]"


@seed("number.valid__seventeen-digit-precision")
def number_precision():
    # 15 digits are not enough for some of these, so printing retries with 17.
    return (b"[0.1,0.30000000000000004,3.141592653589793,"
            b"-2.2250738585072014e-308,1.7976931348623157e308]")


@seed("number.boundary__int-limits")
def number_int_limits():
    # valueint saturates at INT_MAX and INT_MIN.
    values = [0, 1, -1,
              2**31 - 2, 2**31 - 1, 2**31,
              -(2**31) + 1, -(2**31), -(2**31) - 1]
    return ("[" + ",".join(str(v) for v in values) + "]").encode("ascii")


@seed("number.semantic__outside-double-range")
def number_out_of_range():
    # Infinity is printed as null; tiny values underflow.
    return (b'{"inf":1e999,"neginf":-1e999,"denormal":5e-324,'
            b'"underflow":1e-400,"negzero":-0.0}')


@seed("number.malformed__sign-and-dot-without-digits")
def number_no_digits():
    # Only number characters, but strtod converts nothing.
    return b'{"ok":1,"bad":[1,-.e+5]}'


@seed("number.truncated__inside-exponent")
def number_cut_exponent():
    full = b'{"reading":[12.5,-3.25e-17]}'
    return full[:full.index(b"e-17") + 2]


@seed("number.oversized__long-integer-and-fraction")
def number_many_digits():
    integer = "1234567890" * 28
    fraction = "0987654321" * 150
    return ("-" + integer + "." + fraction + "e-20").encode("ascii")


# --------------------------------------------------------------------------
# string
# --------------------------------------------------------------------------

@seed("string.valid__all-short-escapes")
def string_short_escapes():
    return (rb'{"k\"\\\/\b\f\n\r\t":"quote\" back\\ slash\/ '
            rb'bs\b ff\f nl\n cr\r tab\t"}')


@seed("string.valid__unicode-escapes-and-surrogate-pairs")
def string_unicode_escapes():
    # One to four bytes of UTF-8, with both cases of hex digits.
    return rb'["\u0041","\u00e9\u00E9","\u20ac\u20AC","\ud83d\ude00\uD834\uDD1E"]'


@seed("string.valid__raw-utf8")
def string_raw_utf8():
    text = '{"na\u00efve":"\u20ac \u65e5\u672c\u8a9e \U0001f600 \U0010ffff"}'
    return text.encode("utf-8")


@seed("string.valid__raw-control-characters")
def string_raw_controls():
    # cJSON accepts raw control bytes and prints them as escapes.
    return b'["' + bytes(range(1, 32)) + b'\x7f"]'


@seed("string.boundary__code-point-encoding-edges")
def string_code_point_edges():
    items = [
        r"\u0000", r"\u0001", r"\u007f", r"\u0080", r"\u07ff", r"\u0800",
        r"\ud7ff", r"\ue000", r"\uffff", r"\ud800\udc00", r"\udbff\udfff",
    ]
    return ("[" + ",".join('"' + s + '"' for s in items) + "]").encode("ascii")


@seed("string.boundary__print-buffer-plus-one")
def string_print_buffer():
    # cJSON_Print starts with 256 bytes. A top-level string needs its length
    # plus 4, so 252 fits exactly and 253 forces the buffer to grow.
    return b'"' + b"a" * 253 + b'"'


@seed("string.semantic__high-surrogate-without-low")
def string_lone_surrogate():
    return rb'["before","\ud83d\u0041 after"]'


@seed("string.malformed__bad-hex-and-unknown-escape")
def string_bad_escapes():
    return rb'["ok\u00e9","\u00zz","\q"]'


@seed("string.truncated__after-backslash")
def string_cut_after_backslash():
    full = rb'["first","abc\ndef"]'
    return full[:full.index(b"\\") + 1]


@seed("string.oversized__expanding-control-characters")
def string_expanding():
    # Each 0x01 and 0x1f byte grows to six bytes when printed.
    return b'{"big":"' + b'\x01\x1f\\"z' * 600 + b'"}'


# --------------------------------------------------------------------------
# container
# --------------------------------------------------------------------------

@seed("container.valid__mixed-nested")
def container_mixed():
    value = {
        "id": 7,
        "tags": ["a", "b", ["c", {"d": None}]],
        "pos": {"x": 1.5, "y": -2, "on": True, "off": False},
        "rows": [[1, 2], [3, 4], {"last": [5]}],
    }
    return json.dumps(value, separators=(",", ":")).encode("ascii")


@seed("container.valid__empty-arrays-and-objects")
def container_empty():
    return b'{"a":[],"b":{},"c":[ ],"d":{ },"e":[[],{},[[]],[{}]]}'


@seed("container.boundary__nesting-limit-1000")
def container_depth_limit():
    # CJSON_NESTING_LIMIT is 1000: this is the deepest accepted input.
    depth = 1000
    return b"[" * depth + b"]" * depth


@seed("container.semantic__duplicate-and-empty-names")
def container_duplicates():
    return b'{"key":1,"key":[2],"KEY":{"key":3,"key":4},"":5,"":null}'


@seed("container.malformed__trailing-comma-in-object")
def container_trailing_comma():
    return b'{"list":[{"id":1},{"id":2,}],"end":true}'


@seed("container.truncated__after-comma")
def container_cut_after_comma():
    full = b'{"a":[1,{"b":"c"},[true]],"z":0}'
    return full[:full.index(b"[true]")]


@seed("container.oversized__many-members")
def container_many_members():
    values = ["0", '"s"', "[]", "{}", "null", "[1,2]", '{"n":1}']
    members = [
        '"k{}":{}'.format(i, values[i % len(values)]) for i in range(280)
    ]
    return ("{" + ",".join(members) + "}").encode("ascii")


# --------------------------------------------------------------------------
# layout
#
# The target runs cJSON_Minify only after a successful parse, and the parser
# rejects comments inside a value. Comments therefore follow a complete value,
# which parses whenever termination is not required.
# --------------------------------------------------------------------------

@seed("layout.valid__whitespace-around-literals")
def layout_whitespace():
    return (b' \t\r\n{ \t"t" \r\n: \ttrue ,\n"f"\t:\r\nfalse , "n" : null ,'
            b'\n\t"a" : [ true , false\t, null\r\n] }\r\n\t ')


@seed("layout.valid__byte-order-mark")
def layout_bom():
    return b'\xef\xbb\xbf{"bom":[true,null]}'


@seed("layout.valid__trailing-line-and-block-comments")
def layout_comments():
    return (b'{"a": 1, "b": [2, 3]}\n'
            b'// line comment with "quotes"\n'
            b'/* block * with / stars **/ [ 4 , 5 ]\n'
            b'/* two\n   lines */ "tail \\" text" // last, no newline')


@seed("layout.valid__comment-markers-inside-strings")
def layout_markers_in_strings():
    return (rb'{ "url" : "http://example.com/*x*/" , '
            rb'"q" : "a \" // b \" /* c" , "end" : "*/" }')


@seed("layout.boundary__byte-order-mark-plus-one-byte")
def layout_bom_one_byte():
    # The shortest text for which the byte order mark is skipped.
    return b"\xef\xbb\xbf7"


@seed("layout.boundary__comments-of-length-zero-and-one")
def layout_tiny_comments():
    return b"0/**//*x*//***///\n//y\n/*/ */1//"


@seed("layout.semantic__escaped-backslash-before-quote")
def layout_backslash_quote():
    # Minify takes the backslash and quote that end the first string for an
    # escaped quote, so it disagrees with the parser about what is a string.
    return rb'[ "C:\\dir\\" , "/* kept */" , "a // b" , "\\\\" ]'


@seed("layout.malformed__lone-slashes")
def layout_lone_slashes():
    return b'{"a" : true} / * not a comment * / /x/ [ 1 ] /'


@seed("layout.truncated__unclosed-block-comment")
def layout_cut_comment():
    full = b"[ 1 , null ] /* never closed **/"
    return full[:-1]


@seed("layout.oversized__long-whitespace-and-comments")
def layout_long():
    gap = b" \t\r\n" * 200
    return (b"[" + gap + b"true" + gap + b"," + gap + b"false]"
            + b"/*" + b"* /" * 250 + b"*/"
            + b"//" + b"/" * 500 + b"\n"
            + b"/*c*/ //d\n" * 20)


def main():
    if len(sys.argv) != 2:
        print("usage: generate_seeds.py OUTPUT_DIRECTORY", file=sys.stderr)
        return 2
    out_dir = sys.argv[1]
    failures = 0
    for name, build in SEEDS:
        try:
            data = build()
            if len(data) >= 64 * 1024:
                raise ValueError("seed is too large")
            if b"\x00" in data:
                raise ValueError("a NUL byte would end the text early")
            with open(os.path.join(out_dir, name), "wb") as handle:
                handle.write(data)
        except Exception as exc:
            failures += 1
            print("{}: {!r}".format(name, exc), file=sys.stderr)
    print("wrote {} of {} seeds".format(len(SEEDS) - failures, len(SEEDS)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
```