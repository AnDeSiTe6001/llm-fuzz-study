```python
#!/usr/bin/env python3
"""Generate deterministic seed files for fuzzing the libconfuse harness.

Usage: python3 gen_seeds.py <existing-empty-directory>

Each seed is built by its own function. A failure in one seed is reported
and does not stop the others.
"""

import os
import sys
import traceback

SEEDS = []
MAX_SIZE = 64 * 1024 - 1


def seed(fmt, partition, description):
    """Register a seed builder under <format>.<partition>__<description>."""
    def wrap(func):
        SEEDS.append((f"{fmt}.{partition}__{description}", func))
        return func
    return wrap


def b(text):
    return text.encode("utf-8")


# ---------------------------------------------------------------------------
# scalar
# ---------------------------------------------------------------------------

@seed("scalar", "valid", "int-widths-and-bases")
def _():
    return b(
        "number = 0x7fffffff\n"
        "small = -0x10\n"
        "i32 = 0755\n"
        "i64 = 0b1010101\n"
        "u8 = 255\n"
        "u32 = 0xDEADBEEF\n"
        "large = 18446744073709551615\n"
    )


@seed("scalar", "valid", "float-bool-octets")
def _():
    return b(
        "ratio = 6.02e23\n"
        "enabled = yes\n"
        "key = \"de:ad:be:ef:00:ff\"\n"
        "keys = {\"01:02\", \"aa:bb:cc\"}\n"
        "single { port = 8080 host = \"example.org\" }\n"
    )


@seed("scalar", "boundary", "signed-unsigned-limits")
def _():
    return b(
        "small = -128\n"
        "u8 = 256\n"
        "i32 = -2147483649\n"
        "i64 = 9223372036854775807\n"
        "large = 18446744073709551616\n"
        "single { port = 65536 }\n"
        "ratio = 1.7976931348623157e309\n"
        "key = \"\"\n"
    )


@seed("scalar", "semantic", "wrong-types")
def _():
    return b(
        "number = 3.5\n"
        "enabled = maybe\n"
        "u32 = -1\n"
        "ratio = 1.0.0\n"
        "key = \"0g:zz:1\"\n"
        "small = 0x\n"
        "i64 = 0b2\n"
    )


@seed("scalar", "malformed", "missing-value-double-equals")
def _():
    return b("number = = 4\nratio =\nenabled true\nu8 = 1 2\n= 7\n")


@seed("scalar", "truncated", "cut-in-octet-string")
def _():
    return b("number = 0x10\nenabled = off\nkey = \"01:02:0")


@seed("scalar", "oversized", "huge-digit-runs")
def _():
    return b(
        "number = " + "9" * 5000 + "\n"
        "ratio = 0." + "1" * 5000 + "e" + "9" * 50 + "\n"
        "key = \"" + ":".join(["ab"] * 3000) + "\"\n"
    )


# ---------------------------------------------------------------------------
# string
# ---------------------------------------------------------------------------

@seed("string", "valid", "escapes-in-double-quotes")
def _():
    return b(
        'name = "tab\\tnl\\ncr\\rquote\\"back\\\\hex\\x41oct\\101bell\\a\\b\\f\\v\\e"\n'
        "older = 'single \\' quoted with \\\\ backslash'\n"
        "names = {plain, \"dq\", 'sq'}\n"
    )


@seed("string", "valid", "env-and-continuation")
def _():
    return b(
        "name = \"home=${HOME} def=${NO_SUCH_VAR:-fallback} \\\n"
        "continued line\"\n"
        "pointer = \"ptr-${USER:-user}\"\n"
        "single { host = unquoted.host-name_1 }\n"
    )


@seed("string", "boundary", "empty-and-one-char")
def _():
    return b(
        "name = \"\"\n"
        "older = ''\n"
        "pointer = \"x\"\n"
        "names = {\"\", '', a}\n"
        "single { host = \"\\x\" }\n"
    )


@seed("string", "semantic", "string-into-number")
def _():
    return b(
        "number = \"forty-two\"\n"
        "u8 = 'ff'\n"
        "enabled = \"true\"\n"
        "name = ${UNSET_VAR}\n"
        "unknownstring = \"hi\"\n"
    )


@seed("string", "malformed", "bad-escapes-and-env")
def _():
    return b(
        'name = "\\x\\xZ\\777\\q${unterminated"\n'
        "older = ${:-}\n"
        "pointer = \"a\" \"b\"\n"
        "names = {'a'b}\n"
    )


@seed("string", "truncated", "cut-in-escape")
def _():
    return b('name = "valid start\\x4')


@seed("string", "oversized", "long-quoted-and-env")
def _():
    body = "\\x41\\101\\n" * 2000
    env = "${HOME:-" + "d" * 4000 + "}"
    return b('name = "' + body + '"\npointer = "' + env + '"\n')


# ---------------------------------------------------------------------------
# list
# ---------------------------------------------------------------------------

@seed("list", "valid", "brace-lists-and-append")
def _():
    return b(
        "numbers = {1, -2, 0x3, 04}\n"
        "numbers += {5, 6}\n"
        "names = {alpha, \"beta gamma\", 'delta'}\n"
        "names += {epsilon}\n"
        "keys = {\"00:11\"}\n"
        "single { route { codes = {301, 302} } }\n"
    )


@seed("list", "valid", "json-lists-and-empty")
def _():
    return b(
        "numbers = [10, 20, 30]\n"
        "names = [\"x\", \"y\"]\n"
        "keys = {}\n"
        "names += []\n"
        "single { route { codes = [] } }\n"
    )


@seed("list", "boundary", "int16-list-limits")
def _():
    return b(
        "single {\n"
        "  route { codes = {32767, -32768} }\n"
        "  route { codes = {32768, -32769} }\n"
        "  route { codes = {} }\n"
        "  route { codes = {0} }\n"
        "}\n"
    )


@seed("list", "semantic", "mixed-types-and-scalar-append")
def _():
    return b(
        "numbers = {1, two, 3.0}\n"
        "number += {1}\n"
        "names = {a, {nested}}\n"
        "keys = {\"zz\"}\n"
    )


@seed("list", "malformed", "unbalanced-and-trailing-comma")
def _():
    return b(
        "numbers = {1, 2,}\n"
        "names = [a, b}\n"
        "numbers = {,}\n"
        "names = {a b c\n"
        "numbers += \n"
    )


@seed("list", "truncated", "cut-inside-json-list")
def _():
    return b("numbers = {1, 2}\nnames = [\"one\", \"tw")


@seed("list", "oversized", "thousands-of-elements")
def _():
    nums = ", ".join(str(i) for i in range(6000))
    return b("numbers = {" + nums + "}\nnames += [" + ", ".join(["n"] * 3000) + "]\n")


# ---------------------------------------------------------------------------
# section
# ---------------------------------------------------------------------------

@seed("section", "valid", "titled-multi-and-nested")
def _():
    return b(
        "server \"alpha\" {\n"
        "  host = a.example\n  port = 443\n"
        "  route { path = \"/api\" codes = {200} }\n"
        "  route { path = \"/static\" }\n"
        "}\n"
        "server beta { port = 8443 }\n"
        "single { host = solo }\n"
    )


@seed("section", "valid", "keystrval-and-raw")
def _():
    return b(
        "vars { anything = \"one\" other_key = two third = '3' }\n"
        "raw \"first\" { arbitrary { tokens } = here; \"str\" }\n"
        "raw second { }\n"
        "blob { x y z = 1 }\n"
    )


@seed("section", "boundary", "empty-sections-and-titles")
def _():
    return b(
        "server \"\" { }\n"
        "server x { }\n"
        "single { }\n"
        "vars { }\n"
        "raw \"\" { }\n"
        "blob { }\n"
    )


@seed("section", "semantic", "dup-title-and-unknown")
def _():
    return b(
        "raw same { a }\n"
        "raw same { b }\n"
        "server dup { port = 1 }\n"
        "server dup { port = 2 }\n"
        "single title { }\n"
        "server { host = untitled }\n"
        "mystery { a = 1 }\n"
        "single { route { unknownopt = 1 } }\n"
        "vars { nested { x = 1 } }\n"
    )


@seed("section", "malformed", "unbalanced-braces")
def _():
    return b(
        "server a { host = h\n"
        "single { } }\n"
        "raw r { { }\n"
        "blob }\n"
        "vars { = v }\n"
    )


@seed("section", "truncated", "cut-inside-raw-section")
def _():
    return b("server s { port = 1 }\nraw r { some { nested text \"quoted")


@seed("section", "oversized", "many-sections-and-deep-raw")
def _():
    parts = [f"server s{i} {{ route {{ path = \"/{i}\" }} }}\n" for i in range(600)]
    raw = "raw deep { " + "{ " * 2000 + "}" * 2000 + " }\n"
    return b("".join(parts) + raw)


# ---------------------------------------------------------------------------
# function
# ---------------------------------------------------------------------------

@seed("function", "valid", "zero-one-many-args")
def _():
    return b(
        "call()\n"
        "call(one)\n"
        "call(\"a\", 'b', c, 1, 2.5)\n"
        "single { port = 1 }\n"
    )


@seed("function", "valid", "deprecated-options")
def _():
    return b(
        "older = \"still accepted with warning\"\n"
        "old = \"dropped silently\"\n"
        "call(after, deprecated)\n"
        "name = keep\n"
    )


@seed("function", "boundary", "empty-string-args")
def _():
    return b("call(\"\")\ncall('', \"\", '')\ncall(${HOME:-})\n")


@seed("function", "semantic", "call-non-function-and-unknown")
def _():
    return b(
        "name(arg)\n"
        "unknownfunc(1, 2)\n"
        "call = 5\n"
        "call { }\n"
        "server(s)\n"
    )


@seed("function", "malformed", "bad-argument-lists")
def _():
    return b("call(a,,b)\ncall(,)\ncall(a b)\ncall)\ncall((nested))\n")


@seed("function", "truncated", "cut-inside-arguments")
def _():
    return b("call(first, \"second")


@seed("function", "oversized", "many-arguments")
def _():
    args = ", ".join(f"arg{i}" for i in range(5000))
    return b("call(" + args + ")\n")


# ---------------------------------------------------------------------------
# comment
# ---------------------------------------------------------------------------

@seed("comment", "valid", "three-styles")
def _():
    return b(
        "# hash comment\n"
        "// slash comment\n"
        "/* block\n   comment */\n"
        "number = 1 # trailing hash\n"
        "name = x // trailing slash\n"
        "ratio = /* inline */ 0.25\n"
    )


@seed("comment", "valid", "between-every-token")
def _():
    return b(
        "server/*a*/\"t\"/*b*/{/*c*/host/*d*/=/*e*/h/*f*/\n"
        "route # r\n{ codes /*x*/ = /*y*/ { 1 /*z*/, 2 } }\n"
        "}\n"
        "call(/*p*/a/*q*/,/*r*/b)\n"
        "numbers = [ 1, // c\n 2 ]\n"
    )


@seed("comment", "boundary", "empty-comments")
def _():
    return b("#\n//\n/**/\n/***/\nnumber = 2/**/\n#")


@seed("comment", "semantic", "comment-markers-in-strings")
def _():
    return b(
        "name = \"# not a comment // nor /* this */\"\n"
        "older = '/* unclosed in quotes'\n"
        "vars { k = \"#v\" }\n"
        "number = 1#2\n"
    )


@seed("comment", "malformed", "nested-and-stray-close")
def _():
    return b("/* outer /* inner */ still */\nnumber = 1 */\n/ number = 2\n")


@seed("comment", "truncated", "unterminated-block")
def _():
    return b("number = 3\n/* this block never ends\nname = x\n")


@seed("comment", "oversized", "huge-block-comment")
def _():
    return b("/*" + ("*" * 40 + "/ \n") * 800 + "*/\nnumber = 1\n" + "#" * 8000 + "\n")


# ---------------------------------------------------------------------------

def main():
    if len(sys.argv) != 2:
        sys.stderr.write("usage: gen_seeds.py <output-dir>\n")
        return 2
    outdir = sys.argv[1]
    written = 0
    for name, func in SEEDS:
        try:
            data = func()
            if len(data) > MAX_SIZE:
                data = data[:MAX_SIZE]
            with open(os.path.join(outdir, name), "wb") as fh:
                fh.write(data)
            written += 1
        except Exception:
            sys.stderr.write(f"seed {name} failed:\n")
            traceback.print_exc()
    sys.stderr.write(f"wrote {written}/{len(SEEDS)} seeds\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```