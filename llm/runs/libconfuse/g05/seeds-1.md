```python
#!/usr/bin/env python3
"""Deterministic seed generator for the libconfuse fuzz harness (Python 3.13, stdlib only)."""

import os
import sys
import traceback

SEEDS = []


def seed(fmt, partition, desc):
    def wrap(fn):
        SEEDS.append((f"{fmt}.{partition}__{desc}", fn))
        return fn
    return wrap


def b(text):
    return text.encode("utf-8") if isinstance(text, str) else text


# --------------------------------------------------------------------------- scalar

@seed("scalar", "valid", "decimal-octal-hex-integers")
def _():
    return b(
        "number = 2147483647\n"
        "small = -0x80\n"
        "i32 = 017\n"
        "i64 = -9223372036854775807\n"
        "u8 = 0xff\n"
        "u32 = 4294967295\n"
        "large = 0xFFFFFFFFFFFFFFFF\n"
    )


@seed("scalar", "valid", "float-bool-octets")
def _():
    return b(
        "ratio = -1.5e-3\n"
        "enabled = yes\n"
        "enabled = off\n"
        "enabled = true\n"
        'key = "00:ff:7f:80:de:ad"\n'
        "ratio = .25\n"
    )


@seed("scalar", "boundary", "int-width-limits")
def _():
    return b(
        "small = 127\nsmall = -128\nsmall = 128\n"
        "u8 = 0\nu8 = 1\nu8 = 254\nu8 = 255\nu8 = 256\n"
        "i32 = -2147483648\ni32 = 2147483648\n"
        "u32 = 0b11111111111111111111111111111111\n"
        "large = 18446744073709551616\n"
        "single { port = 65535 }\nsingle { port = 65536 }\n"
    )


@seed("scalar", "semantic", "wrong-types-and-ranges")
def _():
    return b(
        "number = abc\n"
        "enabled = maybe\n"
        "u8 = -1\n"
        'key = "0g:zz:1"\n'
        "ratio = 1e999\n"
        "large = -5\n"
        "i64 = 0x1p3\n"
    )


@seed("scalar", "malformed", "missing-and-extra-tokens")
def _():
    return b("number =\n= 5\nsmall 3 4 =\nratio == 0.5\nenabled = = no\nu8 = 0x\n")


@seed("scalar", "truncated", "inside-octet-string")
def _():
    return b('number = 0x10\nratio = 2.5\nkey = "01:02:0')


@seed("scalar", "oversized", "long-digit-runs")
def _():
    octets = ":".join(f"{i % 256:02x}" for i in range(2000))
    return b(
        "number = " + "1" * 3000 + "\n"
        "ratio = 0." + "9" * 3000 + "e-" + "3" * 50 + "\n"
        f'key = "{octets}"\n'
    )


# --------------------------------------------------------------------------- string

@seed("string", "valid", "double-quoted-escapes")
def _():
    return b(
        'name = "tab\\tnl\\nq\\"bs\\\\hex\\x41oct\\101cr\\rdollar\\$x"\n'
        'older = "line one \\\n  continued"\n'
    )


@seed("string", "valid", "single-unquoted-env")
def _():
    return b(
        "name = 'it\\'s single'\n"
        "names = {plain_word, /usr/local/bin, 'q', \"d\"}\n"
        'name = "${HOME}"\n'
        'name = "${UNSET_FUZZ_VAR:-fallback}"\n'
        "name = ${PATH}\n"
    )


@seed("string", "boundary", "empty-and-one-char")
def _():
    return b("name = \"\"\nname = ''\nname = \"x\"\nnames = {\"\", 'a'}\nsingle { host = \"\" }\n")


@seed("string", "semantic", "string-into-numeric")
def _():
    return b(
        'number = "12abc"\n'
        "u8 = 'two hundred'\n"
        'enabled = "${NOPE}"\n'
        'name = "${}"\n'
        'name = "${UNCLOSED"\n'
        "numbers = {\"x\", 'y'}\n"
    )


@seed("string", "malformed", "bad-escapes-adjacent-quotes")
def _():
    return b(
        'name = "a" "b"\n'
        "name = 'x'y'z'\n"
        'name = "\\x \\xZZ \\9 \\q \\777"\n'
        'name = "\\\n'
    )


@seed("string", "truncated", "inside-single-quote")
def _():
    return b("number = 1\nname = 'unterminated \\' still going")


@seed("string", "oversized", "long-escaped-string")
def _():
    body = ("\\x41\\101\\n\\\"" * 2500)
    return b(f'name = "{body}"\nolder = {"w" * 8000}\n')


# --------------------------------------------------------------------------- list

@seed("list", "valid", "brace-lists-append")
def _():
    return b(
        "numbers = {1, 0x2, 03}\n"
        "numbers += {4}\n"
        "names = {\"a\", b, 'c'}\n"
        "names += {d}\n"
        'keys = {"01:02", "ff:ee:dd"}\n'
    )


@seed("list", "valid", "json-brackets-empty")
def _():
    return b(
        "numbers = []\n"
        'names = ["x", "y"]\n'
        'names += ["z"]\n'
        "keys = {}\n"
        "server s { route { codes = [301, 302] } route { codes = {} } }\n"
    )


@seed("list", "boundary", "int16-codes-limits")
def _():
    return b(
        "server a { route { codes = {-32768, 32767, 0, 1} } }\n"
        "server b { route { codes = {32768} } route { codes = {-32769} } }\n"
        "numbers = {9223372036854775807, -9223372036854775808}\n"
    )


@seed("list", "semantic", "mixed-types-list-to-scalar")
def _():
    return b(
        "numbers = {1, two, 3.5}\n"
        "number = {1, 2}\n"
        "name += {x}\n"
        'keys = {"zz", "1:2:3"}\n'
    )


@seed("list", "malformed", "mismatched-brackets")
def _():
    return b("numbers = {1, 2]\nnames = [a,,b}\nnumbers += \nnames = {,}\nnumbers = {1 2}\n")


@seed("list", "truncated", "inside-list")
def _():
    return b("names = {\"a\", 'b', c, \"d")


@seed("list", "oversized", "thousands-of-elements")
def _():
    nums = ", ".join(str(i * 7919 - 20000) for i in range(4000))
    names = ", ".join(f"n{i}" for i in range(2000))
    return b(f"numbers = {{{nums}}}\nnames = [{names}]\n")


# --------------------------------------------------------------------------- section

@seed("section", "valid", "titled-multi-nested")
def _():
    return b(
        'server "a" {\n  host = example.org\n  port = 8080\n'
        '  route { path = "/x" codes = {301} }\n  route {}\n}\n'
        "server b { }\n"
        "single { host = h port = 1 }\n"
    )


@seed("section", "valid", "keystrval-and-raw")
def _():
    return b(
        'vars { foo = bar\n baz = "qux quux"\n n = 5 }\n'
        'raw "r1" { anything goes { nested } "}" \'{\' }\n'
        "raw r2 { }\n"
        "blob { # not parsed\n  x y z = = }\n"
    )


@seed("section", "boundary", "nesting-depth")
def _():
    return b(
        'server "" { }\n'
        "server t { route { } }\n"
        "server u { route { route { } } }\n"
        "vars { }\n"
    )


@seed("section", "semantic", "duplicate-titles-unknown")
def _():
    return b(
        "server a {}\nserver a {}\n"
        "raw x { 1 }\nraw x { 2 }\n"
        "unknown { a = 1 }\n"
        'single "title" { }\n'
        "server { }\n"
        "vars { k = {1,2} }\n"
    )


@seed("section", "malformed", "unbalanced-braces")
def _():
    return b("server x { host = y }}\n{\nsingle { { }\nraw { \n}\n")


@seed("section", "truncated", "inside-raw-section")
def _():
    return b('server a { route { path = "/" } }\nraw r { some { raw "text')


@seed("section", "oversized", "many-sections")
def _():
    parts = [f'server s{i} {{ port = {i} route {{ path = "/{i}" }} }}' for i in range(600)]
    return b("\n".join(parts) + "\n")


# --------------------------------------------------------------------------- function

@seed("function", "valid", "zero-one-many-args")
def _():
    return b('call()\ncall(a)\ncall(a, "b", \'c\', 3, 0x4)\n')


@seed("function", "valid", "deprecated-options")
def _():
    return b('older = "kept"\nold = "dropped"\ncall(1)\nname = n\n')


@seed("function", "boundary", "arg-counts")
def _():
    many = ", ".join(str(i) for i in range(256))
    return b(f'call("")\ncall(x)\ncall({many})\n')


@seed("function", "semantic", "call-as-option")
def _():
    return b("call = 5\nnumber(1, 2)\nserver(1)\nundefined_fn(x)\nold(1)\n")


@seed("function", "malformed", "bad-parens")
def _():
    return b("call(a b)\ncall((x))\ncall(a,\n)\ncall)\ncall(\n")


@seed("function", "truncated", "inside-args")
def _():
    return b('call(a, "b')


@seed("function", "oversized", "thousands-of-args")
def _():
    args = ", ".join(f'"arg{i}"' for i in range(4000))
    return b(f"call({args})\n")


# --------------------------------------------------------------------------- comment

@seed("comment", "valid", "three-styles-between-tokens")
def _():
    return b(
        "# hash comment\n"
        "number /*a*/ = /*b*/ 5 // trailing\n"
        "server /*x*/ \"t\" /**/ { # inside\n"
        "  port // c\n = 1\n"
        "  route /* r */ { codes = { 1 /*c*/, // e\n 2 } }\n"
        "}\n"
        "call( /*a*/ x # e\n, y )\n"
    )


@seed("comment", "valid", "markers-inside-strings")
def _():
    return b(
        'name = "# not // a /* comment */"\n'
        "older = '/* also not */'\n"
        "names = {\"#\", '//'}\n"
    )


@seed("comment", "boundary", "empty-comments")
def _():
    return b("/**/\n#\n//\n/***/\n/* * / */\nnumber = 1#\n")


@seed("comment", "semantic", "commented-value-shift")
def _():
    return b(
        '/* number = "x" */ number = notanumber\n'
        "u8 = // 5\n 300\n"
        "single { # host = a\n unknownkey = b }\n"
    )


@seed("comment", "malformed", "nested-block-comment")
def _():
    return b("/* outer /* inner */ still */\nnumber = 1 */\n")


@seed("comment", "truncated", "inside-block-comment")
def _():
    return b("number = 1\n/* this comment never")


@seed("comment", "oversized", "huge-comments")
def _():
    return b("/*" + "x" * 20000 + "*/\n" + "#" + "y" * 10000 + "\nnumber = 1\n")


# --------------------------------------------------------------------------- main

def main():
    out = sys.argv[1]
    for name, fn in SEEDS:
        try:
            data = fn()
            if len(data) >= 64 * 1024:
                data = data[: 64 * 1024 - 1]
            with open(os.path.join(out, name), "wb") as fh:
                fh.write(data)
        except Exception:
            traceback.print_exc()


if __name__ == "__main__":
    main()
```