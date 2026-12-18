```python
#!/usr/bin/env python3
"""Generate deterministic libconfuse fuzzing seeds for the given harness."""

import os
import sys
import traceback

SEEDS = []


def seed(fmt, part, desc):
    def deco(fn):
        SEEDS.append((f"{fmt}.{part}__{desc}", fn))
        return fn
    return deco


def b(text):
    return text.encode("utf-8") if isinstance(text, str) else text


# ---------------------------------------------------------------- scalar

@seed("scalar", "valid", "int-bases-and-ranges")
def _():
    return b(
        "number = 42\n"
        "small = -0x7f\n"
        "i32 = 0755\n"
        "i64 = -9223372036854775807\n"
        "u8 = 0xff\n"
        "u32 = 4294967295\n"
        "large = 18446744073709551615\n"
    )


@seed("scalar", "valid", "float-bool-octets")
def _():
    return b(
        "ratio = -1.25e-3\n"
        "enabled = yes\n"
        "key = \"de:ad:be:ef:00:7f\"\n"
        "keys = {\"01:02\", \"ff\", \"0a:0b:0c\"}\n"
        "enabled = off\n"
        "ratio = 3.\n"
        "enabled = true\n"
    )


@seed("scalar", "boundary", "int-limits-plus-minus-one")
def _():
    return b(
        "small = -128\nsmall = 127\nsmall = 128\n"
        "u8 = 0\nu8 = 255\nu8 = 256\n"
        "i32 = -2147483648\ni32 = 2147483647\ni32 = 2147483648\n"
        "u32 = 4294967296\n"
        "i64 = -9223372036854775808\ni64 = 9223372036854775808\n"
        "large = 18446744073709551616\n"
        "number = 0\nnumber = 1\nnumber = -1\n"
        "key = \"\"\nkey = \"00\"\n"
    )


@seed("scalar", "semantic", "wrong-types-and-ranges")
def _():
    return b(
        "number = abc\n"
        "u8 = -1\n"
        "large = -5\n"
        "ratio = notafloat\n"
        "enabled = maybe\n"
        "key = \"zz:01\"\n"
        "key = \"0:1:2\"\n"
        "number = {1, 2}\n"
        "i32 = 0b102\n"
        "small = 1e3\n"
        "ratio = 1e999999\n"
    )


@seed("scalar", "malformed", "missing-value-double-equals")
def _():
    return b("number = = 5\nratio 0.5\nenabled =\nu8 == 3\n= 4\nlarge = 0x\n")


@seed("scalar", "truncated", "cut-in-octet-string")
def _():
    return b("number = 0x1F\nenabled = on\nkey = \"aa:bb:c")


@seed("scalar", "oversized", "huge-digit-run")
def _():
    return b("number = " + "9" * 20000 + "\nratio = 0." + "1" * 20000 + "\n")


# ---------------------------------------------------------------- string

@seed("string", "valid", "dq-escapes-all")
def _():
    return b(
        'name = "tab\\tnl\\ncr\\rbs\\\\q\\"sq\\\'bell\\a\\b\\f\\v\\e '
        'oct\\101\\0 hex\\x41\\x7e dollar\\$ end"\n'
        "older = plain-unquoted_token.v2\n"
    )


@seed("string", "valid", "single-quoted-and-env")
def _():
    return b(
        "name = 'it\\'s raw \\n not escaped \\\\ here'\n"
        "pointer = \"ptr-${HOME}-x\"\n"
        "single { host = ${UNSET_FUZZ_VAR:-fallback.example} }\n"
        "names = {${PATH}, 'q', \"multi\\\n  line continued\"}\n"
    )


@seed("string", "boundary", "empty-and-one-char")
def _():
    return b(
        "name = \"\"\nname = ''\nname = x\nname = \"\\x\"\nname = \"\\777\"\n"
        "name = \"\\x0\"\nname = \"${}\"\nname = ${}\n"
        "name = \"" + "A" * 510 + "\"\n"
    )


@seed("string", "semantic", "string-to-int-and-unknown")
def _():
    return b(
        "number = \"twelve\"\n"
        "port = 80\n"
        "nam = typo\n"
        "NAME = upper\n"
        "pointer = \"\"\n"
        "enabled = \"true\"\n"
    )


@seed("string", "malformed", "unterminated-quotes-mixed")
def _():
    return b("name = \"abc'\nname = 'def\"\nname = \"bad\\")


@seed("string", "truncated", "cut-in-continuation")
def _():
    return b("name = \"first line \\\nsecond \\")


@seed("string", "oversized", "long-escaped-string")
def _():
    return b("name = \"" + "\\x41\\n\\101" * 3000 + "\"\n")


# ---------------------------------------------------------------- list

@seed("list", "valid", "brace-lists-and-append")
def _():
    return b(
        "numbers = {1, -2, 0x10, 010}\n"
        "numbers += {99}\n"
        "names = {alpha, \"beta gamma\", 'delta'}\n"
        "names += {\"e\"}\n"
        "keys = {\"01:02\"}\nkeys += {\"ff:ee\"}\n"
    )


@seed("list", "valid", "json-brackets-and-empty")
def _():
    return b(
        "numbers = [3, 4, 5]\n"
        "names = []\n"
        "names += [\"x\", y]\n"
        "single { route { codes = [301, 302] } route { codes = {} } }\n"
    )


@seed("list", "boundary", "int16-limits-in-list")
def _():
    return b(
        "single { route { codes = {-32768, 32767, 32768, -32769, 0} } }\n"
        "numbers = {}\nnumbers = {1}\nnumbers = {,}\n"
    )


@seed("list", "semantic", "scalar-gets-list-and-bad-elems")
def _():
    return b(
        "number = {1, 2, 3}\n"
        "number += {4}\n"
        "numbers = {a, b}\n"
        "numbers = 7\n"
        "keys = {\"xyz\"}\n"
    )


@seed("list", "malformed", "mismatched-brackets")
def _():
    return b("numbers = {1, 2]\nnames = [a, b}\nnumbers = {1,, 2,}\nnames += \n")


@seed("list", "truncated", "cut-inside-list")
def _():
    return b("names = {\"one\", 'two', thr")


@seed("list", "oversized", "thousands-of-elements")
def _():
    return b("numbers = {" + ", ".join(str(i * 7919 - 30000) for i in range(6000)) + "}\n")


# ---------------------------------------------------------------- section

@seed("section", "valid", "titled-multi-with-routes")
def _():
    return b(
        "server \"alpha\" {\n  host = a.example\n  port = 8080\n"
        "  route { path = \"/api\" codes = {200, 201} }\n"
        "  route { path = /static }\n}\n"
        "server beta { port = 443 }\n"
        "single { host = only }\n"
    )


@seed("section", "valid", "keystrval-and-raw")
def _():
    return b(
        "vars { anything = \"value\" other = bare k3 = 'x' }\n"
        "raw \"one\" { nested { braces { } } \"str with } brace\" # c\n }\n"
        "raw two { x = 1 }\n"
        "blob { free text ; = [ ] }\n"
    )


@seed("section", "boundary", "empty-title-and-deep-raw")
def _():
    depth = 200
    return b(
        "server \"\" { }\nserver \"x\" { route { } }\nsingle { }\nvars { }\n"
        "blob " + "{" * depth + "}" * depth + "\n"
    )


@seed("section", "semantic", "dup-raw-title-unknown-sec")
def _():
    return b(
        "raw \"same\" { a }\nraw \"same\" { b }\n"
        "server { host = untitled }\n"
        "single \"titled\" { }\n"
        "mystery { x = 1 }\n"
        "server s { route { unknownopt = 3 } port = 70000 }\n"
    )


@seed("section", "malformed", "unbalanced-braces")
def _():
    return b("server a { host = x \nsingle } {\nvars { = }\n}}\n")


@seed("section", "truncated", "cut-inside-raw")
def _():
    return b("server s { route { path = \"/\" } }\nraw r { inner { text ")


@seed("section", "oversized", "many-titled-sections")
def _():
    parts = [f"server s{i} {{ port = {i} route {{ codes = {{{i % 600}}} }} }}\n" for i in range(800)]
    return b("".join(parts))


# ---------------------------------------------------------------- function

@seed("function", "valid", "zero-one-many-args")
def _():
    return b(
        "call()\n"
        "call(one)\n"
        "call(a, \"b c\", 'd', 42, ${HOME})\n"
        "server s { host = h }\n"
        "call(\"after\")\n"
    )


@seed("function", "valid", "deprecated-options")
def _():
    return b(
        "older = \"still parsed\"\n"
        "old = \"dropped\"\n"
        "name = n\n"
        "older = again\n"
    )


@seed("function", "boundary", "empty-string-args")
def _():
    return b("call(\"\")\ncall(\"\", \"\")\ncall(" + ", ".join(["x"] * 64) + ")\n")


@seed("function", "semantic", "call-unknown-and-option-as-func")
def _():
    return b("nosuch(1, 2)\nnumber(5)\ncall = 3\nold += {1}\n")


@seed("function", "malformed", "bad-paren-and-commas")
def _():
    return b("call(,)\ncall(a,,b)\ncall(a b)\ncall((x))\ncall)\n")


@seed("function", "truncated", "cut-in-arg-list")
def _():
    return b("call(first, \"sec")


@seed("function", "oversized", "huge-arg-count")
def _():
    return b("call(" + ", ".join(f"arg{i}" for i in range(5000)) + ")\n")


# ---------------------------------------------------------------- comment

@seed("comment", "valid", "three-styles-before-options")
def _():
    return b(
        "# hash comment\nnumber = 1 # trailing\n"
        "// slash comment\nname = n // trailing\n"
        "/* block\n comment */ enabled = true\n"
        "server s { /* inner */ port = 1 # x\n }\n"
    )


@seed("comment", "valid", "between-every-token")
def _():
    return b(
        "numbers /*a*/ = /*b*/ { /*c*/ 1 /*d*/ , /*e*/ 2 /*f*/ } /*g*/\n"
        "call /*h*/ ( /*i*/ x /*j*/ , y ) // k\n"
        "single /*l*/ { /*m*/ host /*n*/ = /*o*/ h /*p*/ }\n"
        "name = \"# not // a /* comment\"\n"
    )


@seed("comment", "boundary", "empty-comments")
def _():
    return b("#\n//\n/**/\n/***/\nnumber = 1#\nname = x//\n/*\n*/")


@seed("comment", "semantic", "comment-markers-in-values")
def _():
    return b("number = 5#6\nname = a//b\nnames = {x/*y*/z}\nratio = 1/*2*/\n")


@seed("comment", "malformed", "nested-and-stray-close")
def _():
    return b("/* outer /* inner */ still */\n*/\nnumber = 1\n/ / not comment\n")


@seed("comment", "truncated", "cut-in-block-comment")
def _():
    return b("number = 1\nserver s { /* unterminated block comment ")


@seed("comment", "oversized", "huge-block-comment")
def _():
    return b("/*" + ("* / /* # //\n" * 4000) + "*/\nnumber = 1\n")


# ---------------------------------------------------------------- main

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