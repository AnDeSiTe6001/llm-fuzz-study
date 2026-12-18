```python
#!/usr/bin/env python3
"""Generate deterministic seed files for fuzzing the libconfuse harness."""

import os
import sys

SEEDS = []


def seed(fmt, partition, desc):
    def wrap(func):
        SEEDS.append((f"{fmt}.{partition}__{desc}", func))
        return func
    return wrap


# ---------------------------------------------------------------- scalar

SCALAR_VALID_1 = (
    'number = 0x7fffffff\n'
    'small = -0x10\n'
    'i32 = 0755\n'
    'i64 = -9000000000\n'
    'u8 = 0b1010\n'
    'u32 = 4000000000\n'
    'large = 0xffffffffffffffff\n'
)


@seed("scalar", "valid", "int-hex-octal-binary")
def _():
    return SCALAR_VALID_1


@seed("scalar", "valid", "float-bool-octets")
def _():
    return (
        'ratio = -1.25e-3\n'
        'enabled = yes\n'
        'key = "de:ad:be:ef:00:ff"\n'
        'keys = {"01:02", "aa", ""}\n'
        'enabled = off\n'
        'ratio = 3\n'
    )


@seed("scalar", "boundary", "integer-type-maximums")
def _():
    return (
        'small = 127\n'
        'u8 = 255\n'
        'i32 = -2147483648\n'
        'u32 = 4294967295\n'
        'i64 = 9223372036854775807\n'
        'large = 18446744073709551615\n'
        'single { port = 65535 }\n'
    )


@seed("scalar", "semantic", "int8-overflow-and-bad-bool")
def _():
    return 'small = 128\nenabled = maybe\nkey = "zz:01"\nu8 = -1\n'


@seed("scalar", "malformed", "double-equals-number")
def _():
    return 'number = = 5\nratio = 1.2.3\n'


@seed("scalar", "truncated", "inside-octets-string")
def _():
    text = 'number = 42\nkey = "01:02:03:04:05"\n'
    return text[: text.index("03") + 1]


@seed("scalar", "oversized", "long-digit-run")
def _():
    return "large = 1" + "0" * 6000 + "\nratio = 0." + "9" * 6000 + "\n"


# ---------------------------------------------------------------- string


@seed("string", "valid", "quote-styles-and-escapes")
def _():
    return (
        'name = "tab\\tnl\\ncr\\rbs\\\\ q\\" x\\41 o\\101 esc\\e bell\\a"\n'
        "older = 'single \\' quoted \\\\ $notvar'\n"
        'pointer = unquoted-value.with.dots\n'
    )


@seed("string", "valid", "env-vars-and-continuation")
def _():
    return (
        'name = "${HOME}/sub ${UNSET_FUZZ_VAR:-fallback} end"\n'
        'pointer = ${PATH}\n'
        'older = "first line \\\n    continued"\n'
        "names = {'multi\nline', \"\\$literal\"}\n"
    )


@seed("string", "boundary", "empty-and-one-char")
def _():
    return "name = \"\"\nolder = ''\npointer = x\nnames = {\"\", ''}\n"


@seed("string", "semantic", "list-for-scalar-string")
def _():
    return 'name = {a, b}\nold = "dropped"\nunknown_option = "v"\n'


@seed("string", "malformed", "dangling-quote-mix")
def _():
    return "name = \"abc' \"\nolder = 'x\"\n= \"no key\"\n"


@seed("string", "truncated", "inside-escape")
def _():
    text = 'name = "abc\\x41def"\n'
    return text[: text.index("\\") + 1]


@seed("string", "oversized", "huge-double-quoted")
def _():
    body = ("A\\n\\t${X}" * 2500)[:30000]
    return 'name = "' + body + '"\n'


# ---------------------------------------------------------------- list


@seed("list", "valid", "brace-lists-and-append")
def _():
    return (
        'numbers = {1, 0x2, 010}\n'
        'numbers += {4, 5}\n'
        'names = {"a b", c, \'d\'}\n'
        'names += {e}\n'
        'keys = {"00:01", "ff"}\n'
        'server s { route { codes = {301, 302} codes += {500} } }\n'
    )


@seed("list", "valid", "json-style-brackets")
def _():
    return (
        'numbers = [1, 2, 3]\n'
        'names = ["x", "y"]\n'
        'numbers += [7]\n'
        'keys = []\n'
    )


@seed("list", "boundary", "empty-and-int16-edge")
def _():
    return (
        'numbers = {}\n'
        'names = {only}\n'
        'single { route { codes = {32767, -32768} } }\n'
    )


@seed("list", "semantic", "wrong-element-type")
def _():
    return 'numbers = {1, two, 3}\nsingle { route { codes = {32768} } }\n'


@seed("list", "malformed", "mismatched-brackets")
def _():
    return 'numbers = {1, , 2]\nnames += [a, b}\n'


@seed("list", "truncated", "inside-append-list")
def _():
    text = 'numbers = {1, 2}\nnumbers += {3, 4, 5}\n'
    return text[: text.index("4") + 1]


@seed("list", "oversized", "five-thousand-elements")
def _():
    return "numbers = {" + ", ".join(str(i) for i in range(5000)) + "}\n"


# ---------------------------------------------------------------- section


@seed("section", "valid", "titled-multi-nested")
def _():
    return (
        'server "alpha" {\n'
        '  host = "a.example"\n  port = 8080\n'
        '  route { path = "/x" codes = {200} }\n'
        '  route { path = "/y" }\n'
        '}\n'
        'server beta { port = 0x50 }\n'
        'single { host = h }\n'
    )


@seed("section", "valid", "keystrval-and-raw")
def _():
    return (
        'vars {\n  anything = "1"\n  other = two\n}\n'
        'raw one { this is { raw } text = ; }\n'
        'raw two { }\n'
        'blob { free form "quoted" {nested} }\n'
    )


@seed("section", "boundary", "empty-sections-max-depth")
def _():
    return (
        'single {}\n'
        'server "" {}\n'
        'vars {}\n'
        'blob {}\n'
        'server t { route { } }\n'
    )


@seed("section", "semantic", "duplicate-raw-title-unknown-sec")
def _():
    return (
        'raw same { a }\n'
        'raw same { b }\n'
        'server x {}\nserver x {}\n'
        'nosuch { number = 1 }\n'
    )


@seed("section", "malformed", "two-titles-missing-brace")
def _():
    return 'server "a" "b" {\n  host = h\n}}\nsingle host = x }\n'


@seed("section", "truncated", "inside-nested-route")
def _():
    text = 'server s {\n  route {\n    path = "/p"\n  }\n}\n'
    return text[: text.index("path") + 6]


@seed("section", "oversized", "many-titled-servers")
def _():
    parts = [f'server s{i} {{ port = {i} route {{ path = "/{i}" }} }}\n' for i in range(800)]
    return "".join(parts)


# ---------------------------------------------------------------- function


@seed("function", "valid", "call-arg-counts")
def _():
    return (
        'call()\n'
        'call(one)\n'
        'call("a", \'b\', c, 1, 2.5)\n'
        'server s { host = h }\n'
        'call({not, a, list})\n'
    )


@seed("function", "valid", "deprecated-options")
def _():
    return 'older = "kept"\nold = "dropped"\nnumber = 1\n'


@seed("function", "boundary", "zero-args-nested-in-quotes")
def _():
    return 'call()\ncall("")\ncall(,)\n'


@seed("function", "semantic", "call-non-function")
def _():
    return 'name(1, 2)\ncall = 5\nmissing()\n'


@seed("function", "malformed", "unclosed-paren")
def _():
    return 'call(a, b\ncall)\ncall((x))\n'


@seed("function", "truncated", "inside-arguments")
def _():
    text = 'call(alpha, "beta", gamma)\n'
    return text[: text.index("beta") + 2]


@seed("function", "oversized", "three-thousand-args")
def _():
    return "call(" + ", ".join(f"a{i}" for i in range(3000)) + ")\n"


# ---------------------------------------------------------------- comment


@seed("comment", "valid", "three-styles-attached")
def _():
    return (
        '# hash comment for number\n'
        'number = 1\n'
        '// slash comment for name\n'
        'name = "n"\n'
        '/* block\n   comment for ratio */\n'
        'ratio = 2.0\n'
        'server s {\n  # inside section\n  port = 1\n}\n'
    )


@seed("comment", "valid", "between-every-token")
def _():
    return (
        'numbers/*a*/=/*b*/{/*c*/1/*d*/,/*e*/2/*f*/}/*g*/\n'
        'call/*h*/(/*i*/x/*j*/)# tail\n'
        'server/*k*/t/*l*/{//m\nport=1}\n'
    )


@seed("comment", "boundary", "empty-comments")
def _():
    return "#\n//\n/**/\nnumber = 1 #\n/***/\n"


@seed("comment", "semantic", "comment-before-unknown")
def _():
    return "/* doc */ unknown = 1\n# doc\nnumber = x\n"


@seed("comment", "malformed", "stray-close-and-nested")
def _():
    return "*/ number = 1\n/* outer /* inner */ */\nname = a\n"


@seed("comment", "truncated", "inside-block-comment")
def _():
    text = "number = 1\n/* this block comment never ends */\nname = a\n"
    return text[: text.index("never")]


@seed("comment", "oversized", "huge-block-comment")
def _():
    return "/*" + ("comment * / # // " * 2000) + "*/\nnumber = 1\n"


# ---------------------------------------------------------------- main


def main():
    out = sys.argv[1]
    for name, func in SEEDS:
        try:
            data = func()
            if isinstance(data, str):
                data = data.encode("utf-8")
            data = data[: 64 * 1024 - 1]
            with open(os.path.join(out, name), "wb") as fh:
                fh.write(data)
        except Exception as exc:  # keep going on any single failure
            print(f"seed {name} failed: {exc}", file=sys.stderr)


if __name__ == "__main__":
    main()
```