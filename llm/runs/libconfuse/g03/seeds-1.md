```python
#!/usr/bin/env python3
"""Generate fuzzing seeds for the libconfuse harness (STRICT and LENIENT parse)."""

import os
import sys
import traceback

SEEDS = []


def seed(fmt, partition, desc):
    def wrap(fn):
        SEEDS.append((f"{fmt}.{partition}__{desc}", fn))
        return fn
    return wrap


def lines(*parts):
    return ("\n".join(parts) + "\n").encode("utf-8")


# ---------------------------------------------------------------- scalar
@seed("scalar", "valid", "decimal-octal-hex-integers")
def _():
    return lines(
        "number = 42",
        "small = -0x10",
        "i32 = 0755",
        "i64 = -9000000000",
        "u8 = 0xff",
        "u32 = 4000000000",
        "large = 0xFFFFFFFFFFFF",
    )


@seed("scalar", "valid", "float-bool-octets")
def _():
    return lines(
        "ratio = -1.25e-3",
        "enabled = yes",
        "enabled = off",
        "enabled = true",
        'key = "de:ad:be:ef"',
        'keys = {"01:02", "ff:00:7f"}',
    )


@seed("scalar", "boundary", "int-limits-and-binary")
def _():
    return lines(
        "small = -128",
        "small = 127",
        "small = 128",
        "u8 = 0",
        "u8 = 255",
        "u8 = 256",
        "i32 = -2147483648",
        "i32 = 2147483648",
        "i64 = -9223372036854775808",
        "i64 = 9223372036854775807",
        "large = 18446744073709551615",
        "large = 18446744073709551616",
        "u32 = 0b11111111111111111111111111111111",
        "ratio = 1.7976931348623157e308",
    )


@seed("scalar", "semantic", "wrong-types-and-range")
def _():
    return lines(
        'number = "abc"',
        "u8 = -1",
        "enabled = maybe",
        "ratio = 1e999",
        "ratio = nan",
        'key = "zz:01"',
        'key = "0"',
        "small = 1.5",
    )


@seed("scalar", "malformed", "doubled-operators")
def _():
    return lines(
        "number = = 5",
        "ratio = 1.2.3",
        "u8 = 0x",
        "enabled true false",
        "}",
    )


@seed("scalar", "truncated", "inside-octet-string")
def _():
    return b'number = 0x1F\nratio = 2.5\nkey = "de:ad:'


@seed("scalar", "oversized", "huge-digit-strings")
def _():
    return lines(
        "number = " + "9" * 3000,
        "ratio = 0." + "1" * 3000 + "e-5",
        'key = "' + ":".join("ab" for _ in range(1000)) + '"',
    )


# ---------------------------------------------------------------- string
@seed("string", "valid", "quote-styles-and-escapes")
def _():
    return lines(
        r'name = "tab\tnl\nquote\"bs\\hex\x41oct\101 dollar\$ bell\a"',
        r"older = 'single \'quoted\' back\\slash \n kept'",
        "names = {unquoted_word, 'two', \"three\"}",
    )


@seed("string", "valid", "env-vars-and-continuation")
def _():
    return lines(
        'name = "${HOME:-/tmp}/sub"',
        "pointer = ${PATH}",
        'names = {"pre-${USER:-user}-post", ${UNSET_FUZZ_VAR:-fallback}}',
        'single { host = "line one \\',
        '  line two" }',
    )


@seed("string", "boundary", "empty-and-one-char")
def _():
    return lines(
        'name = ""',
        "name = ''",
        "name = x",
        'name = "\\x"',
        'name = "\\0"',
        'name = "\\777"',
        'name = "${}"',
    )


@seed("string", "semantic", "unknown-option-and-number-as-string")
def _():
    return lines(
        'nickname = "x"',
        "name = 123",
        "name = true",
        "name = ${UNSET_FUZZ_VAR}",
        'pointer = ""',
        'name = "${NOCLOSE"',
    )


@seed("string", "malformed", "mismatched-quotes")
def _():
    return lines(
        "name = 'abc\"",
        'older = "def\' ',
        'names = {"a\\q\\z"',
        "= value",
    )


@seed("string", "truncated", "after-backslash")
def _():
    return b'name = "ok"\nolder = "abc\\'


@seed("string", "oversized", "long-escaped-string")
def _():
    body = "".join("\\x%02x\\t\\\"" % (i % 256) for i in range(2500))
    return lines('name = "' + body + '"', "older = '" + "s" * 8000 + "'")


# ---------------------------------------------------------------- list
@seed("list", "valid", "braces-and-append")
def _():
    return lines(
        "numbers = {1, 2, 3}",
        "numbers += {0x4, 05}",
        "names = {\"a\", b, 'c'}",
        "names += {d}",
        'keys = {"01:02", "ff"}',
    )


@seed("list", "valid", "json-brackets-and-empty")
def _():
    return lines(
        "numbers = []",
        'names = ["x", "y"]',
        "keys = {}",
        "single {",
        "  route { codes = [200, 301] }",
        "  route { codes += [500] }",
        "}",
    )


@seed("list", "boundary", "int16-limits-and-single")
def _():
    return lines(
        "numbers = {7}",
        'names = {""}',
        "server s { route { codes = {-32768, 32767} } }",
        "server t { route { codes = {32768, -32769} } }",
    )


@seed("list", "semantic", "wrong-element-types")
def _():
    return lines(
        'numbers = {1, "two", 3.5}',
        "enabled = {true}",
        'name += {"x"}',
        'keys = {"zz"}',
        "codes = {1}",
    )


@seed("list", "malformed", "mixed-delimiters")
def _():
    return lines(
        "numbers = {1 2,, 3]",
        "names = [a, b}",
        "numbers += ",
        "{ }",
    )


@seed("list", "truncated", "open-list")
def _():
    return b"names = {a, b}\nnumbers = {1, 2,"


@seed("list", "oversized", "many-elements")
def _():
    nums = ", ".join(str(i * 7919 % 100003) for i in range(5000))
    return lines("numbers = {" + nums + "}", "names = [" + ", ".join("n%d" % i for i in range(1500)) + "]")


# ---------------------------------------------------------------- section
@seed("section", "valid", "titled-multi-and-nested")
def _():
    return lines(
        'server "alpha" {',
        '  host = "example.org"',
        "  port = 8080",
        '  route { path = "/a" codes = {200} }',
        '  route { path = "/b" }',
        "}",
        "server beta {}",
        "single { host = local port = 1 }",
    )


@seed("section", "valid", "keystrval-and-raw")
def _():
    return lines(
        "vars {",
        "  alpha = 1",
        '  beta = "two words"',
        "  gamma = 'three'",
        "}",
        'raw "r1" { anything { nested = [1] } "quoted }" }',
        "raw r2 { }",
        "blob { free text ; 123 }",
    )


@seed("section", "boundary", "empty-title-and-deep-raw")
def _():
    depth = 200
    return lines(
        'server "" {}',
        "server x {",
        "  route {}",
        "}",
        "blob " + "{" * depth + "}" * depth,
    )


@seed("section", "semantic", "duplicate-titles-unknown")
def _():
    return lines(
        "raw dup { a }",
        "raw dup { b }",
        "server same {}",
        "server same { port = 70000 }",
        "server { }",
        "single title { }",
        "unknown { x = 1 }",
        "vars { a = 1 a = 2 }",
    )


@seed("section", "malformed", "unbalanced-braces")
def _():
    return lines(
        'server "a" { { } } }',
        "single = { }",
        "vars { = }",
        "raw { ",
    )


@seed("section", "truncated", "inside-nested")
def _():
    return b'server "a" {\n  host = h\n  route {\n    path = "/'


@seed("section", "oversized", "many-sections")
def _():
    out = ["server s%d { port = %d route { path = \"/%d\" } }" % (i, i, i) for i in range(400)]
    out += ["raw r%d { %d }" % (i, i) for i in range(100)]
    return lines(*out)


# ---------------------------------------------------------------- function
@seed("function", "valid", "zero-one-many-args")
def _():
    return lines(
        "call()",
        "call(a)",
        "call(\"x\", 'y', 3, ${HOME:-/})",
    )


@seed("function", "valid", "deprecated-options")
def _():
    return lines(
        'older = "kept but warned"',
        'old = "dropped"',
        "call(z)",
        'name = "after"',
    )


@seed("function", "boundary", "empty-and-trailing-args")
def _():
    return lines(
        'call("")',
        "call(a,)",
        "call(,)",
        "call( )",
    )


@seed("function", "semantic", "non-function-calls")
def _():
    return lines(
        "number(5)",
        "unknown(1, 2)",
        "call = 5",
        "call { }",
        "include(\"/nonexistent/fuzz.conf\")",
        "older(x)",
    )


@seed("function", "malformed", "broken-parentheses")
def _():
    return lines("call(a b))", "call((", "call)", "(")


@seed("function", "truncated", "inside-argument")
def _():
    return b"call(\"a\", 'b"


@seed("function", "oversized", "many-arguments")
def _():
    return lines("call(" + ", ".join("arg%d" % i for i in range(3000)) + ")")


# ---------------------------------------------------------------- comment
@seed("comment", "valid", "three-styles-between-tokens")
def _():
    return lines(
        "# hash comment",
        "number /* c1 */ = /* c2 */ 5 // trailing",
        "// line comment",
        "server /* a */ \"t\" /* b */ { // c",
        "  port # d",
        "  = 9",
        "} /* end */",
        "call(/* x */ a /* y */, b) # z",
    )


@seed("comment", "valid", "comment-markers-in-strings")
def _():
    return lines(
        'names = { "a" /* c */, # hash',
        '  "b // not comment", \'# not either\', "/* nor */" }',
        'name = "#"',
    )


@seed("comment", "boundary", "empty-comments-at-eof")
def _():
    return b"#\n//\n/**/\n/***/\nnumber = 1 /*\n*/\n#"


@seed("comment", "semantic", "comment-splits-option")
def _():
    return lines("num/*x*/ber = 5", "enab//led = true", "ratio = 1#.5")


@seed("comment", "malformed", "nested-and-stray-closers")
def _():
    return lines("/* outer /* inner */ still */", "*/", "number = 1 */")


@seed("comment", "truncated", "unclosed-block")
def _():
    return b"number = 1\n/* never closed\nname = x"


@seed("comment", "oversized", "long-and-many-comments")
def _():
    out = ["/* " + "c" * 20000 + " */"]
    out += ["# %d" % i for i in range(1500)]
    out.append("number = 1")
    return lines(*out)


def main():
    outdir = sys.argv[1]
    for name, fn in SEEDS:
        try:
            data = fn()
            with open(os.path.join(outdir, name), "wb") as f:
                f.write(data)
        except Exception:
            traceback.print_exc()


if __name__ == "__main__":
    main()
```