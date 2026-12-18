```python
#!/usr/bin/env python3
"""Generate seed files for fuzzing libconfuse through the harness's parse().

Usage: python3 gen_seeds.py <existing-empty-directory>

Every seed is the full text of one configuration file. Seeds only use the
options declared by the harness. The output is the same on every run.
"""

import os
import re
import sys
import traceback

SEEDS = []
_NAME_RE = re.compile(r"^[a-z]+\.[a-z]+__[a-z0-9-]+$")


def seed(fmt, partition, description):
    """Register a seed builder under <format>.<partition>__<description>."""
    def wrap(func):
        SEEDS.append((f"{fmt}.{partition}__{description}", func))
        return func
    return wrap


def text(s):
    return s.encode("utf-8")


# A small valid base used by the truncated seeds, so each cut lands inside a
# real structure.
BASE = (
    "# base configuration\n"
    "number = 42\n"
    'name = "hello world"\n'
    "numbers = {1, 2, 3}\n"
    'server "alpha" {\n'
    '    host = "example.org"\n'
    "    port = 8080\n"
    '    route { path = "/a" codes = {200, 301} }\n'
    "}\n"
    "/* trailing block comment */\n"
)


# --------------------------------------------------------------------------
# scalar
# --------------------------------------------------------------------------

@seed("scalar", "valid", "int-bases-all-widths")
def scalar_valid_ints():
    return text(
        "number = 12345\n"
        "small = -0x7f\n"
        "i32 = 0755\n"
        "i64 = -0x7fffffffffffffff\n"
        "u8 = 0377\n"
        "u32 = 0xdeadbeef\n"
        "large = 18446744073709551615\n"
        "single {\n"
        "    port = 0x1f90\n"
        "}\n"
    )


@seed("scalar", "valid", "float-bool-octets")
def scalar_valid_float_bool_octets():
    return text(
        "ratio = -6.02e23\n"
        "enabled = yes\n"
        'key = "de:ad:be:ef:00:ff"\n'
        'keys = {"01", "0a:0b", "ca:fe:ba:be"}\n'
        "ratio = .25\n"
        "enabled = off\n"
        "enabled = True\n"
        "ratio = 1E-308\n"
    )


@seed("scalar", "boundary", "integer-type-limits")
def scalar_boundary():
    return text(
        "small = -128\n"
        "small = 127\n"
        "small = 128\n"
        "u8 = 0\n"
        "u8 = 254\n"
        "u8 = 255\n"
        "u8 = 256\n"
        "i32 = -2147483648\n"
        "i32 = 2147483647\n"
        "i32 = 2147483648\n"
        "i64 = -9223372036854775808\n"
        "i64 = 9223372036854775807\n"
        "u32 = 4294967295\n"
        "u32 = 4294967296\n"
        "large = 18446744073709551616\n"
        'key = ""\n'
        'key = "ff"\n'
        "single { port = 65534 port = 65535 port = 65536 }\n"
    )


@seed("scalar", "semantic", "wrong-types-and-binary")
def scalar_semantic():
    return text(
        "enabled = maybe\n"
        "ratio = abc\n"
        "number = 0b101101\n"
        "u8 = -1\n"
        'key = "zz:01:g"\n'
        'key = "1:2:3"\n'
        "number = 1.5\n"
        "ratio = 0x1p-3\n"
        "number = {1, 2}\n"
    )


@seed("scalar", "malformed", "broken-assignments")
def scalar_malformed():
    return text(
        "number = = 5\n"
        "ratio = 1.2.3\n"
        "number 7\n"
        "= 9\n"
        "u32 = 0x\n"
        "enabled =\n"
        "small = -\n"
    )


@seed("scalar", "truncated", "inside-octets-string")
def scalar_truncated():
    return text(
        "number = 0x10\n"
        "ratio = 3.5e2\n"
        'key = "de:ad:be:'
    )


@seed("scalar", "oversized", "huge-digit-and-octet-tokens")
def scalar_oversized():
    digits = "1" + "0" * 6000
    octets = ":".join(f"{i % 256:02x}" for i in range(3000))
    return text(
        f"number = {digits}\n"
        f"ratio = 0.{'9' * 4000}e-{'1' * 50}\n"
        f'key = "{octets}"\n'
    )


# --------------------------------------------------------------------------
# string
# --------------------------------------------------------------------------

@seed("string", "valid", "double-quoted-escapes")
def string_valid_escapes():
    return text(
        'name = "tab\\there\\nnewline \\"quoted\\" back\\\\slash '
        'hex\\x41\\x7a octal\\101\\0 esc\\e bell\\a cr\\r ff\\f"\n'
        'single { host = "a\\$b \\${notvar}" }\n'
    )


@seed("string", "valid", "single-unquoted-env-continuation")
def string_valid_mixed():
    return text(
        "name = 'it\\'s literal \\n here'\n"
        "names = {plain-word, 'single', \"double\", /usr/local/bin}\n"
        "pointer = ${HOME:-/tmp}\n"
        'name = "${USER:-nobody} at ${PATH}"\n'
        'name = "first line \\\n'
        '    continued line"\n'
        "name = unquoted.value_with-chars\n"
    )


@seed("string", "boundary", "lengths-around-error-buffer")
def string_boundary():
    # 510..513 characters straddle the 512-byte message buffer in on_error.
    lines = ['name = ""', "name = 'x'", 'names = {""}']
    for n in (510, 511, 512, 513):
        lines.append(f"undefined{n} = \"{'s' * n}\"")
    lines.append(f"name = \"{'q' * 511}\"")
    return text("\n".join(lines) + "\n")


@seed("string", "semantic", "wrong-target-and-unset-env")
def string_semantic():
    return text(
        'name = {"a", "b"}\n'
        'bogus = "unknown option"\n'
        "name = ${LIBCONFUSE_SEED_UNSET_VAR}\n"
        'name = "${LIBCONFUSE_SEED_UNSET:-fallback}"\n'
        'number = "forty two"\n'
        'enabled = "true-ish"\n'
        'pointer = ""\n'
    )


@seed("string", "malformed", "bad-escapes-and-quotes")
def string_malformed():
    return text(
        'name = "bad hex \\x and \\xZZ and octal \\9"\n'
        "name = 'mismatched\"\n"
        'name = "${unclosed"\n'
        "name = ${\n"
        'name = "a" "b"\n'
        "name = \\\n"
    )


@seed("string", "truncated", "after-backslash-in-string")
def string_truncated():
    return text(
        "number = 1\n"
        'name = "complete"\n'
        'single { host = "partial value \\'
    )


@seed("string", "oversized", "long-escaped-string")
def string_oversized():
    chunk = "abc\\tdef\\n\\x41\\101\\\"" * 1400
    return text(f'name = "{chunk}"\n' + f"pointer = {'p' * 12000}\n")


# --------------------------------------------------------------------------
# list
# --------------------------------------------------------------------------

@seed("list", "valid", "brace-lists-and-append")
def list_valid_brace():
    return text(
        "numbers = {1, -2, 0x10, 017}\n"
        "numbers += {99}\n"
        "names = {alpha, 'beta', \"gamma\"}\n"
        "names += {delta}\n"
        'keys = {"01:02", "ff"}\n'
        "single {\n"
        "    route { codes = {100, -100, 0x7fff} }\n"
        "}\n"
    )


@seed("list", "valid", "json-style-and-empty")
def list_valid_json():
    return text(
        "numbers = [1, 2, 3]\n"
        "names = []\n"
        'names += ["x", "y"]\n'
        "keys = {}\n"
        'server "s" { route { codes = [500, 503] } }\n'
    )


@seed("list", "boundary", "int16-codes-and-sizes")
def list_boundary():
    return text(
        "numbers = {}\n"
        "names = {only}\n"
        "single {\n"
        "    route { codes = {32766, 32767, -32768} }\n"
        "    route { codes = {32768} }\n"
        "    route { codes = {-32769} }\n"
        "    route { codes = {} }\n"
        "}\n"
    )


@seed("list", "semantic", "mixed-types-and-append-to-scalar")
def list_semantic():
    return text(
        'numbers = {1, "two", 3.5}\n'
        "number += {1}\n"
        "names = 5\n"
        'keys = {"zz", "1"}\n'
        "unknownlist = {a, b}\n"
        "unknownlist += [c]\n"
    )


@seed("list", "malformed", "bad-separators-and-brackets")
def list_malformed():
    return text(
        "numbers = {1,,2}\n"
        "numbers = {1 2}\n"
        "numbers = [1, 2}\n"
        "numbers = {{1}}\n"
        "numbers = {,}\n"
        "numbers += \n"
        "names = ]\n"
    )


@seed("list", "truncated", "inside-open-list")
def list_truncated():
    return text("names = {a, b}\nnumbers = [10, 20,\n    30, 40")


@seed("list", "oversized", "five-thousand-elements")
def list_oversized():
    items = ", ".join(str((i * 7919) % 100000 - 50000) for i in range(5000))
    return text(f"numbers = {{{items}}}\n")


# --------------------------------------------------------------------------
# section
# --------------------------------------------------------------------------

@seed("section", "valid", "titled-multi-and-nested")
def section_valid_titled():
    return text(
        'server "alpha" {\n'
        '    host = "alpha.example"\n'
        "    port = 443\n"
        '    route { path = "/x" codes = {200} }\n'
        '    route { path = "/y" }\n'
        "}\n"
        "server beta { }\n"
        "single {\n"
        "    host = solo\n"
        "    route { }\n"
        "}\n"
    )


@seed("section", "valid", "keystrval-and-raw")
def section_valid_raw():
    return text(
        "vars {\n"
        "    alpha = one\n"
        '    beta = "two words"\n'
        "    gamma = 'three'\n"
        "}\n"
        'raw "r1" {\n'
        '    anything goes { nested { deeper } } "str" = 1\n'
        "}\n"
        "raw r2 { }\n"
        "blob { a = b ; c, d }\n"
    )


@seed("section", "boundary", "empty-titles-and-depth")
def section_boundary():
    return text(
        'server "" { }\n'
        'server "x" { route { } }\n'
        "vars { }\n"
        'raw "" { }\n'
        "blob { { { { } } } }\n"
        "single { route { route { } } }\n"
    )


@seed("section", "semantic", "duplicate-titles-and-unknown")
def section_semantic():
    return text(
        'raw "dup" { first }\n'
        'raw "dup" { second }\n'
        'server "same" { port = 1 }\n'
        'server "same" { port = 2 }\n'
        "server { host = untitled }\n"
        'single "titled" { host = x }\n'
        "mystery { a = 1 }\n"
        "vars { k = {1, 2} }\n"
        "number { }\n"
    )


@seed("section", "malformed", "unbalanced-braces")
def section_malformed():
    return text(
        'server "a" "b" { }\n'
        "single { host = x\n"
        "}\n"
        "}\n"
        "vars { = v }\n"
        "blob { } }\n"
        "{ }\n"
    )


@seed("section", "truncated", "inside-nested-section")
def section_truncated():
    return text(
        'server "alpha" {\n'
        '    host = "x"\n'
        "    route {\n"
        '        path = "/p"\n'
        "        codes = {200"
    )


@seed("section", "oversized", "many-routes-and-big-raw")
def section_oversized():
    routes = "".join(f'  route {{ path = "/r{i}" }}\n' for i in range(800))
    raw = " ".join(f"tok{i} {{ }}" for i in range(1200))
    return text(f'server "big" {{\n{routes}}}\nblob {{ {raw} }}\n')


# --------------------------------------------------------------------------
# function
# --------------------------------------------------------------------------

@seed("function", "valid", "zero-one-many-args")
def function_valid_calls():
    return text(
        "call()\n"
        "call(one)\n"
        "call(a, \"b c\", 'd', 1, 2.5, ${HOME:-/})\n"
        "number = 3\n"
        "call(\"x\\ty\")\n"
    )


@seed("function", "valid", "deprecated-options")
def function_valid_deprecated():
    return text(
        'older = "still accepted"\n'
        "old = dropped\n"
        "call(after, deprecated)\n"
        'older = "again"\n'
    )


@seed("function", "boundary", "two-hundred-fifty-seven-args")
def function_boundary():
    args = ", ".join(f"a{i}" for i in range(257))
    return text(f"call()\ncall(x)\ncall({args})\n")


@seed("function", "semantic", "unknown-and-misused-functions")
def function_semantic():
    return text(
        "nofunc(1, 2)\n"
        "call = 5\n"
        "name(x)\n"
        "include(nonexistent)\n"
        "call += {1}\n"
        "single { call(inner) }\n"
    )


@seed("function", "malformed", "broken-argument-lists")
def function_malformed():
    return text(
        "call(a,, b)\n"
        "call(a b)\n"
        "call)(\n"
        "call(,)\n"
        "call((nested))\n"
    )


@seed("function", "truncated", "inside-argument-string")
def function_truncated():
    return text("call(first)\ncall(a, \"unterminated arg")


@seed("function", "oversized", "huge-argument")
def function_oversized():
    return text(f"call(\"{'A' * 30000}\", {'b' * 10000})\n")


# --------------------------------------------------------------------------
# comment
# --------------------------------------------------------------------------

@seed("comment", "valid", "three-styles-before-options")
def comment_valid_styles():
    return text(
        "# hash comment for number\n"
        "number = 1\n"
        "// slash comment for name\n"
        'name = "n"\n'
        "/* block comment\n"
        "   spanning lines for numbers */\n"
        "numbers = {1}\n"
        'server "s" {\n'
        "    # inside section\n"
        "    port = 1 // trailing\n"
        "}\n"
    )


@seed("comment", "valid", "between-every-token")
def comment_valid_between():
    return text(
        "name /*a*/ = /*b*/ \"v\" /*c*/\n"
        "numbers /*d*/ = /*e*/ { /*f*/ 1 /*g*/ , /*h*/ 2 /*i*/ }\n"
        "server /*j*/ \"t\" /*k*/ { /*l*/ host /*m*/ = /*n*/ h /*o*/ }\n"
        "call /*p*/ ( /*q*/ a /*r*/ , /*s*/ b /*t*/ )\n"
        "enabled = true # end\n"
    )


@seed("comment", "boundary", "empty-comments-and-eof")
def comment_boundary():
    return text("#\n//\n/**/\n/***/\n/* */number = 1/**/\n#no newline at eof")


@seed("comment", "semantic", "comment-markers-in-strings")
def comment_semantic():
    return text(
        "# the next option does not exist\n"
        "missing = 1\n"
        'name = "# not a comment // nor this /* nor this */"\n'
        "name = 'single // quoted # text'\n"
        "/* comment for a bad value */ small = 1000\n"
    )


@seed("comment", "malformed", "stray-and-nested-markers")
def comment_malformed():
    return text(
        "/* outer /* inner */ leftover */\n"
        "*/\n"
        "name = a / b\n"
        "number = 5 / / x\n"
        "name = a#b\n"
    )


@seed("comment", "truncated", "inside-block-comment")
def comment_truncated():
    return text(BASE + "numbers += {4}\n/* this block comment never\n   ends")


@seed("comment", "oversized", "forty-kib-comment")
def comment_oversized():
    body = ("lorem ipsum * / # // " * 2000)[:40000]
    return text(f"/*{body}*/\nnumber = 1\n# {'x' * 8000}\nname = ok\n")


# --------------------------------------------------------------------------

def main():
    if len(sys.argv) != 2:
        print("usage: gen_seeds.py <output-dir>", file=sys.stderr)
        return 2
    out_dir = sys.argv[1]
    written = 0
    for name, builder in SEEDS:
        try:
            if not _NAME_RE.match(name):
                raise ValueError(f"bad seed name {name!r}")
            data = builder()
            if len(data) >= 64 * 1024:
                raise ValueError(f"{name} is {len(data)} bytes")
            with open(os.path.join(out_dir, name), "wb") as fh:
                fh.write(data)
            written += 1
        except Exception:
            print(f"failed to build {name}", file=sys.stderr)
            traceback.print_exc()
    print(f"wrote {written}/{len(SEEDS)} seeds to {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```