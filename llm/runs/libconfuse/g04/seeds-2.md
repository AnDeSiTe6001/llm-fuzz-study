```python
#!/usr/bin/env python3
"""Generate deterministic libconfuse fuzzing seeds for the harness in the task."""

import os
import sys
import traceback

SEEDS = []


def seed(name):
    def wrap(fn):
        SEEDS.append((name, fn))
        return fn
    return wrap


def b(text):
    return text.encode("utf-8")


# ---------------------------------------------------------------- scalar ----

@seed("scalar.valid__integer-bases")
def _():
    return b(
        "number = 42\n"
        "small = -0x10\n"
        "i32 = 0777\n"
        "i64 = -0x7fffffff\n"
        "u8 = 0xff\n"
        "u32 = 4000000000\n"
        "large = 0x123456789abcdef\n"
    )


@seed("scalar.valid__float-bool-octets")
def _():
    return b(
        "ratio = -1.5e-3\n"
        "enabled = yes\n"
        "key = \"0a:ff:10:de:ad\"\n"
        "keys = {\"01:02\", \"ff\"}\n"
        "single {\n  port = 65535\n}\n"
    )


@seed("scalar.boundary__type-limits-and-binary")
def _():
    return b(
        "small = 127\n"
        "small = -128\n"
        "u8 = 0\n"
        "u8 = 255\n"
        "i32 = -2147483648\n"
        "u32 = 4294967295\n"
        "i64 = -9223372036854775808\n"
        "large = 18446744073709551615\n"
        "number = 0b1011\n"
        "ratio = 1.7976931348623157e308\n"
        "enabled = off\n"
        "key = \"\"\n"
        "single { port = 65536 }\n"
    )


@seed("scalar.semantic__out-of-range-and-wrong-type")
def _():
    return b(
        "small = 128\n"
        "u8 = -1\n"
        "u32 = 4294967296\n"
        "large = -1\n"
        "number = abc\n"
        "ratio = notafloat\n"
        "enabled = maybe\n"
        "key = \"zz:01\"\n"
    )


@seed("scalar.malformed__double-equals-and-dots")
def _():
    return b(
        "number = = 5\n"
        "ratio = 1.2.3\n"
        "enabled true\n"
        "u8 = 0x\n"
        "= 7\n"
    )


@seed("scalar.truncated__inside-octet-string")
def _():
    return b("ratio = 1.5\nenabled = true\nkey = \"0a:f")


@seed("scalar.oversized__huge-digit-token")
def _():
    return b(
        "number = " + "9" * 6000 + "\n"
        "ratio = 0." + "1" * 3000 + "e" + "9" * 50 + "\n"
        "key = \"" + ":".join("%02x" % (i % 256) for i in range(4000)) + "\"\n"
    )


# ---------------------------------------------------------------- string ----

@seed("string.valid__double-quote-escapes-continuation")
def _():
    return b(
        'name = "tab\\there \\"q\\" back\\\\slash \\x41\\101 nl\\n cr\\r ff\\f bell\\b esc\\e"\n'
        'older = "first line \\\n'
        '  continued line"\n'
    )


@seed("string.valid__single-unquoted-env")
def _():
    return b(
        "name = 'single \\'quoted\\' \\\\ $HOME ${HOME}'\n"
        "names = {unquoted_word, ${HOME}, \"${UNSET_VAR_XYZ:-fallback}\", 'lit ${X}'}\n"
        "pointer = \"pointer-value\"\n"
    )


@seed("string.boundary__lengths-0-1-255-256-257")
def _():
    return b(
        'name = ""\n'
        "name = 'x'\n"
        'name = "' + "a" * 255 + '"\n'
        'name = "' + "b" * 256 + '"\n'
        'name = "' + "c" * 257 + '"\n'
        "name = " + "d" * 256 + "\n"
        'name = "\\x"\n'
        'name = "\\0\\377\\400"\n'
    )


@seed("string.semantic__list-to-scalar-and-append")
def _():
    return b(
        "name = {a, b}\n"
        "name += \"more\"\n"
        "pointer = {p}\n"
        "nosuchstring = \"value\"\n"
        "NAME = upper\n"
    )


@seed("string.malformed__unterminated-env-and-newline")
def _():
    return b(
        'name = "unterminated ${HOME\n'
        "older = ${:-}\n"
        "name = 'no close\n"
        "next = 1\n"
    )


@seed("string.truncated__inside-escape")
def _():
    return b('name = "ok"\nolder = "abc\\')


@seed("string.oversized__long-escape-heavy-string")
def _():
    body = "\\n\\t\\x41\\101\\\"" * 3000
    return b('name = "' + body + '"\nnames = {' + "w" * 20000 + "}\n")


# ------------------------------------------------------------------ list ----

@seed("list.valid__brace-and-append")
def _():
    return b(
        "numbers = {1, 2, 3}\n"
        "numbers += {4, 5}\n"
        "names = {\"a\", 'b', c}\n"
        "names += {d}\n"
        "single {\n  route {\n    codes = {301, 302}\n    codes += {500}\n  }\n}\n"
    )


@seed("list.valid__json-and-empty")
def _():
    return b(
        "numbers = [10, -20, 0x30, 010]\n"
        "names = []\n"
        "keys = [\"01:02\", \"ff:ee\"]\n"
        "numbers += []\n"
        "names = {}\n"
    )


@seed("list.boundary__int16-codes-limits")
def _():
    return b(
        "single {\n"
        "  route { codes = {32767, -32768} }\n"
        "  route { codes = {32768} }\n"
        "  route { codes = {-32769} }\n"
        "  route { codes = {0} }\n"
        "}\n"
        "numbers = {7}\n"
    )


@seed("list.semantic__wrong-element-types")
def _():
    return b(
        "numbers = {1, two, 3.5}\n"
        "names = 5\n"
        "keys = {\"gg\"}\n"
        "number = {1, 2}\n"
        "unknownlist += {x}\n"
    )


@seed("list.malformed__mixed-brackets-and-commas")
def _():
    return b(
        "numbers = {1,,2}\n"
        "numbers = {1 2}\n"
        "numbers = [1, 2}\n"
        "names = {a, b,}\n"
        "numbers + = {1}\n"
    )


@seed("list.truncated__inside-list")
def _():
    return b("names = {a, b}\nnumbers = [1, 2, ")


@seed("list.oversized__six-thousand-elements")
def _():
    return b("numbers = {" + ", ".join(str(i * 7 - 3000) for i in range(6000)) + "}\n")


# --------------------------------------------------------------- section ----

@seed("section.valid__titled-and-nested")
def _():
    return b(
        "server \"alpha\" {\n"
        "  host = \"a.example\"\n"
        "  port = 8080\n"
        "  route { path = \"/x\" codes = {200} }\n"
        "  route { path = /y }\n"
        "}\n"
        "server beta { port = 443 }\n"
        "single { host = local }\n"
    )


@seed("section.valid__keystrval-and-raw")
def _():
    return b(
        "vars {\n  foo = bar\n  baz = \"qux quux\"\n  n = 3\n}\n"
        "raw \"r1\" {\n  anything ; goes { nested { braces } } here = 1\n}\n"
        "raw \"r2\" { }\n"
        "blob {\n  free text \"with quotes\" and # hash\n}\n"
    )


@seed("section.boundary__depth-and-empty-title")
def _():
    return b(
        "single { }\n"
        "server \"\" { }\n"
        "server x { route { route { path = deep } } }\n"
        "vars { }\n"
    )


@seed("section.semantic__duplicate-raw-title-unknown")
def _():
    return b(
        "raw \"dup\" { a }\n"
        "raw \"dup\" { b }\n"
        "single \"titled\" { }\n"
        "server { host = notitle }\n"
        "nosuchsection { x = 1 }\n"
        "single { }\n"
        "single { }\n"
    )


@seed("section.malformed__extra-braces-and-titles")
def _():
    return b(
        "server \"a\" \"b\" {\n}\n"
        "single { host = x }}\n"
        "vars { = }\n"
        "server c host = y }\n"
    )


@seed("section.truncated__inside-raw-section")
def _():
    return b("server s { port = 1 }\nraw \"r\" {\n  some { nested text")


@seed("section.oversized__many-titled-sections")
def _():
    parts = ["server \"s%d\" { port = %d route { } }\n" % (i, i) for i in range(1200)]
    return b("".join(parts))


# -------------------------------------------------------------- function ----

@seed("function.valid__zero-one-many-args")
def _():
    return b(
        "call()\n"
        "call(one)\n"
        "call(a, \"b c\", 'd', 4, ${HOME})\n"
    )


@seed("function.valid__deprecated-and-pointer")
def _():
    return b(
        "older = \"warned\"\n"
        "old = \"dropped\"\n"
        "pointer = \"ptr-value\"\n"
        "call(after_deprecated)\n"
    )


@seed("function.boundary__empty-and-trailing-args")
def _():
    return b(
        "call(\"\")\n"
        "call(a,)\n"
        "call(,)\n"
        "call(" + ", ".join("x" for _ in range(255)) + ")\n"
    )


@seed("function.semantic__call-misuse")
def _():
    return b(
        "call = 5\n"
        "unknownfunc(1, 2)\n"
        "number(3)\n"
        "server s { call() }\n"
        "old = {x}\n"
    )


@seed("function.malformed__bad-arguments")
def _():
    return b(
        "call(a b)\n"
        "call((a))\n"
        "call a)\n"
        "call(a = 1)\n"
    )


@seed("function.truncated__inside-argument-string")
def _():
    return b("call(first)\ncall(\"abc")


@seed("function.oversized__thousands-of-args")
def _():
    return b("call(" + ", ".join("arg%d" % i for i in range(4000)) + ")\n")


# --------------------------------------------------------------- comment ----

@seed("comment.valid__three-styles")
def _():
    return b(
        "# hash comment\n"
        "number = 1\n"
        "// slash comment\n"
        "name = \"n\"\n"
        "/* block\n   comment */\n"
        "enabled = true\n"
    )


@seed("comment.valid__between-every-token")
def _():
    return b(
        "number /*a*/ = /*b*/ 5 // tail\n"
        "numbers /*c*/ = /*d*/ { /*e*/ 1 /*f*/, /*g*/ 2 /*h*/ } # tail\n"
        "server /*i*/ \"t\" /*j*/ { /*k*/ port /*l*/ = /*m*/ 9 /*n*/ }\n"
        "call /*o*/ ( /*p*/ a /*q*/ , /*r*/ b /*s*/ )\r\n"
    )


@seed("comment.boundary__empty-comments-at-eof")
def _():
    return b("/**/\n#\n//\nnumber = 1/**/\n/***/\n# no newline at eof")


@seed("comment.semantic__comment-markers-in-strings")
def _():
    return b(
        "name = \"#not a comment // nor /* this */\"\n"
        "# comment before unknown option\n"
        "unknownopt = 1\n"
        "/* comment before deprecated */\n"
        "older = 'x // y'\n"
    )


@seed("comment.malformed__stray-and-nested-block")
def _():
    return b(
        "*/\n"
        "/* outer /* inner */ still outer? */\n"
        "number = 1 */\n"
    )


@seed("comment.truncated__inside-block-comment")
def _():
    return b("number = 1\n/* this comment never\n ends")


@seed("comment.oversized__giant-block-comment")
def _():
    return b("/*" + ("* /" * 12000) + "*/\nnumber = 1\n# " + "x" * 8000 + "\n")


# ------------------------------------------------------------------ main ----

def main():
    out = sys.argv[1]
    for name, fn in SEEDS:
        try:
            data = fn()
            if len(data) >= 64 * 1024:
                data = data[: 64 * 1024 - 1]
            with open(os.path.join(out, name), "wb") as f:
                f.write(data)
        except Exception:
            traceback.print_exc()


if __name__ == "__main__":
    main()
```