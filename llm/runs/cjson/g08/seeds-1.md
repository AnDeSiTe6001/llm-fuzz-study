```python
#!/usr/bin/env python3
"""Generate seed files for fuzzing cJSON (JSON text only, no option bytes)."""

import os
import sys

SEEDS = []


def seed(name):
    """Register a function that returns the bytes of one seed."""
    def register(func):
        SEEDS.append((name, func))
        return func
    return register


# --------------------------------------------------------------------------
# number
# --------------------------------------------------------------------------

@seed("number.valid__negative-exponent")
def number_valid_exponent():
    # Every exponent spelling that strtod sees, with both signs.
    return b"[-1.5e-7,2E+10,3e5,-4.25E-3,6.02214076e23,-0.0]"


@seed("number.valid__seventeen-digit-precision")
def number_valid_precision():
    # 15 digits do not round-trip here, so print_number retries with %1.17g.
    return b'{"sum":0.30000000000000004,"third":0.3333333333333333,"short":0.5}'


@seed("number.boundary__int-limits-and-63-chars")
def number_boundary_limits():
    # valueint saturates at INT_MIN/INT_MAX. The last number has 63 characters,
    # the most that fits the 64-byte stack buffer of older versions.
    limits = [0, 1, 2147483646, 2147483647, 2147483648,
              -2147483647, -2147483648, -2147483649]
    parts = [str(n).encode("ascii") for n in limits]
    parts.append(b"0." + b"1" * 61)
    return b"[" + b",".join(parts) + b"]"


@seed("number.semantic__outside-double-range")
def number_semantic_range():
    # Infinity is printed as null; the small values underflow.
    return b"[1e999,-1e999,1e-999,1.7976931348623157e308,4.9e-324]"


@seed("number.malformed__lenient-forms-then-double-minus")
def number_malformed_signs():
    # cJSON tolerates the first four forms, then strtod consumes nothing.
    return b"[01,1.,-.5,-007,--1]"


@seed("number.truncated__after-exponent-sign")
def number_truncated_exponent():
    return b'{"a":[10,-12.5e+'


@seed("number.oversized__long-integer-and-fraction")
def number_oversized_digits():
    digits = b"1234567890"
    return b"[" + digits * 25 + b"." + digits * 60 + b"e-200]"


# --------------------------------------------------------------------------
# string
# --------------------------------------------------------------------------

@seed("string.valid__simple-escapes")
def string_valid_simple():
    # All eight one-character escapes, in a name as well as in a value.
    return rb'{"k\t\"\\":"\b\f\n\r\t\"\\\/"}'


@seed("string.valid__unicode-escapes-one-to-three-bytes")
def string_valid_unicode():
    # UTF-8 output of 1, 2 and 3 bytes, with upper and lower case hex digits.
    return rb'["\u0041","\u00e9\u00E9","\u20ac\u20AC","\uabcd\uABCD"]'


@seed("string.valid__surrogate-pairs")
def string_valid_surrogates():
    return rb'{"\ud83d\ude00":"x\uD834\uDD1Ey\ud83d\ude80"}'


@seed("string.valid__raw-utf8-and-control-bytes")
def string_valid_raw():
    # cJSON accepts raw control bytes and prints them as \u00XX.
    text = "\u00e9\u20ac\U0001f600".encode("utf-8")
    controls = bytes(range(1, 32)) + b"\x7f"
    return b'["' + text + b'","' + controls + b'"]'


@seed("string.boundary__code-point-edges")
def string_boundary_code_points():
    # Both sides of each UTF-8 length change, plus an empty string and \u0000.
    return (rb'["","a","\u0000","\u0001","\u007f\u0080","\u07ff\u0800",'
            rb'"\ud7ff\ue000","\uffff\ud800\udc00","\udbff\udfff"]')


@seed("string.boundary__print-buffer-256-plus-one")
def string_boundary_print_buffer():
    # 253 characters, two quotes and the terminators need one byte more than
    # the 256-byte default print buffer, which forces a reallocation.
    return b'"' + b"A" * 253 + b'"'


@seed("string.semantic__lone-high-surrogate")
def string_semantic_lone_surrogate():
    # The second escape is well formed but is not a low surrogate.
    return rb'["ok","\ud800\u0041"]'


@seed("string.malformed__bad-hex-then-unknown-escape")
def string_malformed_escape():
    # parse_hex4 returns 0 for the bad digit; \x is then rejected.
    return rb'["\u12G4","\x41"]'


@seed("string.truncated__after-backslash")
def string_truncated_backslash():
    # The scan for the closing quote has to stop right after a backslash.
    return b'{"key":"abc\\n def\\'


@seed("string.oversized__control-bytes-expand-sixfold")
def string_oversized_controls():
    # Each input byte becomes six output bytes.
    return b'["' + b"\x01\x1f\x0b" * 1100 + b'"]'


# --------------------------------------------------------------------------
# container
# --------------------------------------------------------------------------

@seed("container.valid__empty-in-every-position")
def container_valid_empty():
    return b'[[],{},[[]],[{}],{"a":[],"b":{}},[ ],{ }]'


@seed("container.valid__mixed-types-nested")
def container_valid_mixed():
    return (b'{"id":7,"tags":["a","b",null],"on":true,"off":false,'
            b'"sub":{"list":[1,[2,[3,{"deep":-1.5}]]],"s":"t"}}')


@seed("container.boundary__nesting-limit-1000")
def container_boundary_nesting():
    # CJSON_NESTING_LIMIT is 1000: the deepest input that is still accepted.
    depth = 1000
    return b"[" * depth + b"]" * depth


@seed("container.semantic__duplicate-and-case-variant-names")
def container_semantic_duplicates():
    return b'{"a":1,"a":[2],"A":{"a":3},"":4,"":5,"a":null}'


@seed("container.malformed__missing-colon")
def container_malformed_colon():
    # Fails after a partial tree was built, so the cleanup path runs.
    return b'{"a":[1,{"b":"c"}],"d":{"e":[true],"f" 2}}'


@seed("container.truncated__after-nested-comma")
def container_truncated_comma():
    return b'{"a":[1,{"b":[true,{"c":"d"},'


@seed("container.oversized__object-with-300-members")
def container_oversized_members():
    values = [b"1", b'"v"', b"[]", b"{}", b"null"]
    members = [
        b'"k%d":%s' % (i, values[i % len(values)]) for i in range(300)
    ]
    return b"{" + b",".join(members) + b"}"


# --------------------------------------------------------------------------
# layout
#
# The target calls cJSON_Minify only after a successful parse, and the parser
# does not accept comments. Comments therefore follow a complete value, which
# parses whenever require_termination is off.
# --------------------------------------------------------------------------

@seed("layout.valid__bom-whitespace-literals")
def layout_valid_bom():
    return (b"\xef\xbb\xbf \t\r\n[ true ,\tfalse\r\n, null ,"
            b' { "a" :\n1 , "b"\t: [ ] } ] \r\n\t ')


@seed("layout.valid__line-comments-after-value")
def layout_valid_line_comments():
    return b'{"a": 1} // first /* not a block\n// second\r\n [2, 3] // end\n'


@seed("layout.valid__block-comments-after-value")
def layout_valid_block_comments():
    return b'[1, 2] /* one * / ** // \n two */ {"b" : /* in */ null} /***/ 3'


@seed("layout.valid__comment-markers-inside-strings")
def layout_valid_markers_in_strings():
    # Minify has to copy strings unchanged and honour escaped quotes.
    return (rb'{ "url" : "http://host/*path*/" ,'
            rb' "q" : "a \" // b \" /* c */" , "end" : "\\" }')


@seed("layout.boundary__bom-plus-one-digit")
def layout_boundary_bom():
    # The shortest text for which skip_utf8_bom looks at the mark.
    return b"\xef\xbb\xbf1"


@seed("layout.boundary__empty-comments-and-final-slash")
def layout_boundary_empty_comments():
    # Zero-length block and line comments, then a slash before the NUL.
    return b"0/**//*/*///\n//\n/"


@seed("layout.semantic__names-contradict-literals")
def layout_semantic_names():
    return (b'{ "true" : false, "false" : true, "null" : "null",'
            b' "/*" : 1, "*/" : 2, "//" : "\\n" }')


@seed("layout.malformed__misspelled-literal")
def layout_malformed_literal():
    return b"[ null, true, false, falsy ]"


@seed("layout.truncated__open-block-comment")
def layout_truncated_comment():
    # The value is complete, so Minify reaches the unterminated comment.
    return b'{"a": [1, 2]} /* never closed *'


@seed("layout.oversized__long-whitespace-and-comments")
def layout_oversized_runs():
    return (b"[" + b" \t\r\n" * 250 + b"1" + b"\n" * 250 + b"]"
            + b" /*" + b"* / " * 250 + b"*/"
            + b" //" + b"/*" * 400 + b"\n 2")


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
            if b"\0" in data:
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