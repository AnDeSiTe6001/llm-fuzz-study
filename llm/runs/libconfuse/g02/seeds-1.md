```python
#!/usr/bin/env python3
"""Generate deterministic libconfuse fuzzing seeds (Python 3.13, stdlib only).

Usage: python3 gen_seeds.py <empty-output-directory>
"""

import os
import re
import sys
import traceback

SEEDS = []
NAME_RE = re.compile(r"^[a-z]+\.[a-z]+__[a-z0-9-]+$")
MAX_SIZE = 64 * 1024 - 1


def seed(name):
    def register(func):
        SEEDS.append((name, func))
        return func
    return register


# --------------------------------------------------------------------------
# scalar
# --------------------------------------------------------------------------

@seed("scalar.valid__integer-bases")
def scalar_valid_integer_bases():
    return (
        "number = 42\n"
        "small = -0x7f\n"
        "i32 = 0777\n"
        "i64 = 0x7fffffffffffffff\n"
        "u8 = 0xff\n"
        "u32 = 037777777777\n"
        "large = 18446744073709551615\n"
    )


@seed("scalar.valid__float-bool-octets")
def scalar_valid_float_bool_octets():
    return (
        "ratio = -1.5e-3\n"
        "enabled = yes\n"
        "key = \"de:ad:be:ef:00:7f\"\n"
        "keys = {\"01:02\", \"ff\"}\n"
        "single {\n"
        "  port = 0x1f90\n"
        "}\n"
        "ratio = 6.02E+23\n"
        "enabled = off\n"
        "enabled = True\n"
    )


@seed("scalar.boundary__integer-limits")
def scalar_boundary_integer_limits():
    return (
        "small = -128\n"
        "small = 127\n"
        "small = 128\n"
        "u8 = 0b11111111\n"
        "u8 = 256\n"
        "i32 = 2147483647\n"
        "i32 = 2147483648\n"
        "u32 = 4294967295\n"
        "i64 = -9223372036854775808\n"
        "large = 18446744073709551616\n"
        "key = \"\"\n"
        "single { port = 65535 }\n"
        "server \"edge\" { port = 65536 }\n"
    )


@seed("scalar.semantic__wrong-types")
def scalar_semantic_wrong_types():
    return (
        "number = \"abc\"\n"
        "enabled = maybe\n"
        "ratio = 1.0.0\n"
        "key = \"zz:01:g\"\n"
        "u8 = -1\n"
        "large = -5\n"
        "small = 0x\n"
        "ratio = nan\n"
        "port = 80\n"
    )


@seed("scalar.malformed__bad-assignments")
def scalar_malformed_bad_assignments():
    return (
        "number = = 5\n"
        "ratio 1.5\n"
        "enabled =\n"
        "= true\n"
        "key = de::ad\n"
        "number = 1 2 3\n"
    )


@seed("scalar.truncated__inside-octets")
def scalar_truncated_inside_octets():
    return "number = 0x7fff\nenabled = true\nkey = \"de:ad:b"


@seed("scalar.oversized__long-number-and-octets")
def scalar_oversized_long_number():
    digits = "9" * 4000
    zeros = "0" * 3000
    octets = ":".join("%02x" % (i & 0xFF) for i in range(6000))
    return (
        "number = " + digits + "\n"
        "ratio = 0." + zeros + "1e-400\n"
        "key = \"" + octets + "\"\n"
    )


# --------------------------------------------------------------------------
# string
# --------------------------------------------------------------------------

@seed("string.valid__double-quoted-escapes")
def string_valid_double_quoted_escapes():
    return (
        r'name = "tab\there\nnew \"q\" back\\ hex\x41 oct\101 esc\e bell\a cr\r ff\f"'
        "\n"
        r'names = {"\x7e", "\0", "dollar \$ sign"}'
        "\n"
    )


@seed("string.valid__single-unquoted-continuation")
def string_valid_single_unquoted_continuation():
    return (
        "name = 'it\\'s literal \\n not an escape'\n"
        "names = {plain_word, 'single', \"double\", path/to-x.y}\n"
        "pointer = some-pointer-value\n"
        "name = \"first part \\\n"
        "second part\"\n"
        "name = \"multi\n"
        "line string\"\n"
    )


@seed("string.boundary__empty-and-single-char")
def string_boundary_empty_and_single_char():
    return (
        "name = \"\"\n"
        "name = ''\n"
        "name = \"x\"\n"
        "name = y\n"
        "names = {\"\"}\n"
        "name = \"${}\"\n"
        "name = \"\\x\"\n"
        "name = \"\\x4\"\n"
        "name = \"\\777\"\n"
    )


@seed("string.semantic__env-vars-wrong-target")
def string_semantic_env_vars():
    return (
        "name = \"${HOME}/x ${UNDEFINED_VAR_ZZ:-fallback} ${:-} ${A:-${B}}\"\n"
        "number = ${UNSET_NUMBER_ZZ:-12x}\n"
        "enabled = ${UNSET_BOOL_ZZ:-perhaps}\n"
        "nonexistent = \"x\"\n"
        "name = $PATH\n"
        "name = \"${UNCLOSED\"\n"
    )


@seed("string.malformed__unbalanced-quotes")
def string_malformed_unbalanced_quotes():
    return (
        "name = 'abc\"\n"
        "name = \"abc'\n"
        "name = \"abc\" \"def\"\n"
        "name = abc\"def\n"
        "names = {\"a\" \"b\"}\n"
        "name = \"ends with backslash\\"
    )


@seed("string.truncated__inside-escape")
def string_truncated_inside_escape():
    return "name = \"hello\"\nnames = {\"a\", 'b'}\nname = \"abc\\x4"


@seed("string.oversized__long-quoted-string")
def string_oversized_long_string():
    chunk = r"abc\n\t\x41\101\"\\${X:-y} "
    body = chunk * 1800
    return "name = \"" + body + "\"\nnames = {'" + "z" * 8000 + "'}\n"


# --------------------------------------------------------------------------
# list
# --------------------------------------------------------------------------

@seed("list.valid__brace-and-append")
def list_valid_brace_and_append():
    return (
        "numbers = {1, -2, 0x10, 017}\n"
        "numbers += {3, 4}\n"
        "names = {\"a\", 'b', c}\n"
        "names += {d}\n"
        "keys = {\"01:02\", \"ff:ee:dd\"}\n"
        "server \"s\" {\n"
        "  route {\n"
        "    codes = {200, 301, 404}\n"
        "    codes += {500}\n"
        "  }\n"
        "}\n"
    )


@seed("list.valid__json-style")
def list_valid_json_style():
    return (
        "numbers = [1, 2, 3]\n"
        "names = []\n"
        "names += [\"x\", \"y\"]\n"
        "keys = [\"aa\", \"bb:cc\"]\n"
        "server \"j\" { route { codes = [100, 204] } }\n"
    )


@seed("list.boundary__empty-and-int16-limits")
def list_boundary_empty_and_limits():
    return (
        "numbers = {}\n"
        "numbers += {}\n"
        "names = {\"only\"}\n"
        "keys = {}\n"
        "server \"a\" { route { codes = {-32768, 32767} } }\n"
        "server \"b\" { route { codes = {-32769, 32768} } }\n"
        "server \"c\" { route { codes = {} } }\n"
    )


@seed("list.semantic__wrong-element-types")
def list_semantic_wrong_element_types():
    return (
        "numbers = {1, \"two\", 3.5}\n"
        "enabled = {true}\n"
        "name = {a, b}\n"
        "numbers += 5\n"
        "keys = {\"xyz\"}\n"
        "number += {1}\n"
    )


@seed("list.malformed__mismatched-brackets")
def list_malformed_mismatched_brackets():
    return (
        "numbers = {1, 2]\n"
        "names = [a, b}\n"
        "numbers = {1,,2}\n"
        "numbers = {,}\n"
        "numbers = {1 2}\n"
        "numbers = {{1}}\n"
        "names += \n"
    )


@seed("list.truncated__open-list")
def list_truncated_open_list():
    return "numbers = {1, 2, 3,\nnames = {\"a\", \"b"


@seed("list.oversized__many-elements")
def list_oversized_many_elements():
    nums = ", ".join(str(i * 7 - 3000) for i in range(5000))
    names = ", ".join("n%d" % i for i in range(1500))
    return "numbers = {" + nums + "}\nnames = [" + names + "]\n"


# --------------------------------------------------------------------------
# section
# --------------------------------------------------------------------------

@seed("section.valid__titled-and-nested")
def section_valid_titled_nested():
    return (
        "server \"web\" {\n"
        "  host = \"example.org\"\n"
        "  port = 8080\n"
        "  route { path = \"/a\" codes = {200} }\n"
        "  route { path = \"/b\" }\n"
        "}\n"
        "server 'api' {\n"
        "  host = api.example.org\n"
        "}\n"
        "single {\n"
        "  host = localhost\n"
        "  port = 443\n"
        "}\n"
    )


@seed("section.valid__keystrval-and-raw")
def section_valid_keystrval_and_raw():
    return (
        "vars {\n"
        "  alpha = \"1\"\n"
        "  beta = two\n"
        "  gamma = 'three'\n"
        "}\n"
        "raw \"first\" {\n"
        "  anything here { nested } \"str\" = ; ,\n"
        "}\n"
        "raw \"second\" {}\n"
        "blob { x y z 1 2 3 }\n"
    )


@seed("section.boundary__nesting-depth")
def section_boundary_nesting_depth():
    deep = "{" * 64 + "}" * 64
    return (
        "server \"\" {}\n"
        "single { route { } }\n"
        "server \"x\" { route { route { } } }\n"
        "raw \"deep\" { " + deep + " }\n"
        "vars { }\n"
    )


@seed("section.semantic__duplicate-titles-unknown")
def section_semantic_duplicate_titles():
    return (
        "raw \"dup\" { a }\n"
        "raw \"dup\" { b }\n"
        "server \"a\" { port = 1 }\n"
        "server \"a\" { port = 2 }\n"
        "single \"title\" { }\n"
        "server { }\n"
        "unknown { x = 1 }\n"
        "vars { k = { 1, 2 } }\n"
        "blob \"t\" { }\n"
    )


@seed("section.malformed__unbalanced-braces")
def section_malformed_unbalanced_braces():
    return (
        "server \"x\" { host = y\n"
        "single { { } }\n"
        "}\n"
        "}\n"
        "raw { }\n"
        "vars = { a = b }\n"
    )


@seed("section.truncated__inside-raw")
def section_truncated_inside_raw():
    return "server \"s\" { host = h }\nraw \"r\" {\n  text { more \"quoted"


@seed("section.oversized__many-sections")
def section_oversized_many_sections():
    parts = []
    for i in range(400):
        parts.append("server \"s%d\" { port = %d route { path = \"/%d\" } }\n"
                     % (i, i, i))
    parts.append("vars {\n")
    for i in range(300):
        parts.append("  k%d = v%d\n" % (i, i))
    parts.append("}\n")
    return "".join(parts)


# --------------------------------------------------------------------------
# function
# --------------------------------------------------------------------------

@seed("function.valid__argument-counts")
def function_valid_argument_counts():
    return (
        "call()\n"
        "call(a)\n"
        "call(a, \"b\", 'c', 1, 2.5, ${UNSET_ARG_ZZ:-d})\n"
        "number = 1\n"
        "call(\"with\\tescape\")\n"
    )


@seed("function.valid__deprecated-options")
def function_valid_deprecated_options():
    return (
        "older = \"still accepted\"\n"
        "old = \"dropped value\"\n"
        "pointer = abc\n"
        "call(x)\n"
        "older = again\n"
    )


@seed("function.boundary__argument-count-limits")
def function_boundary_argument_count():
    def args(n):
        return ", ".join("a%d" % i for i in range(n))
    return (
        "call(\"\")\n"
        "call(single)\n"
        "call(" + args(255) + ")\n"
        "call(" + args(256) + ")\n"
        "call(" + args(257) + ")\n"
    )


@seed("function.semantic__function-misuse")
def function_semantic_misuse():
    return (
        "call = 5\n"
        "number(1, 2)\n"
        "undefined_fn(1)\n"
        "older(1)\n"
        "server(\"x\")\n"
        "old = {a, b}\n"
    )


@seed("function.malformed__bad-call-syntax")
def function_malformed_bad_call():
    return (
        "call(a b)\n"
        "call(,)\n"
        "call(a,)\n"
        "call((a))\n"
        "call)\n"
        "call({1})\n"
    )


@seed("function.truncated__open-paren")
def function_truncated_open_paren():
    return "call(one)\ncall(a, \"b"


@seed("function.oversized__many-long-args")
def function_oversized_long_args():
    many = ", ".join("\"arg%05d\"" % i for i in range(3000))
    return "call(" + many + ")\ncall(" + "q" * 12000 + ")\n"


# --------------------------------------------------------------------------
# comment
# --------------------------------------------------------------------------

@seed("comment.valid__three-styles")
def comment_valid_three_styles():
    return (
        "# hash comment\n"
        "// slash comment\n"
        "/* block comment */\n"
        "number /* c1 */ = /* c2 */ 5 # tail\n"
        "name = \"x\" // tail\n"
        "/* multi\n   line\n   block */\n"
        "enabled = true\n"
    )


@seed("comment.valid__inside-structures")
def comment_valid_inside_structures():
    return (
        "numbers = { 1, /* mid */ 2, # end\n 3 }\n"
        "names = [ \"a\" // x\n , b ]\n"
        "server /* t */ \"s\" /* b */ {\n"
        "  # host comment\n"
        "  host = h\n"
        "  route { /* r */ path = \"/\" }\n"
        "}\n"
        "call(/* a */ x, // b\n y)\n"
        "name = \"# not a comment /* nor this */\"\n"
        "/* braces { } \"quotes\" ' */\n"
    )


@seed("comment.boundary__empty-comments")
def comment_boundary_empty_comments():
    return "#\n//\n/**/\n/***/\nnumber = 1 /**/\n/* * / */\n#"


@seed("comment.semantic__commented-unknown")
def comment_semantic_commented_unknown():
    return (
        "/* describes a missing option */\n"
        "bogus = 1\n"
        "# comment before wrong type\n"
        "number = \"text\"\n"
        "// comment on deprecated\n"
        "old = x\n"
        "/* comment */ /* twice */ ratio = abc\n"
    )


@seed("comment.malformed__nested-and-stray")
def comment_malformed_nested_stray():
    return (
        "/* outer /* inner */ still */\n"
        "number = 1 */\n"
        "name = / / x\n"
        "/ * not a comment * /\n"
    )


@seed("comment.truncated__open-block")
def comment_truncated_open_block():
    return "number = 1\n/* never closed\nname = \"x\"\n"


@seed("comment.oversized__long-comments")
def comment_oversized_long_comments():
    block = "/*" + ("long comment text * / " * 1400) + "*/\n"
    lines = "".join("# line %d\n" % i for i in range(1500))
    return block + lines + "number = 1\n"


# --------------------------------------------------------------------------

def main():
    if len(sys.argv) != 2:
        print("usage: %s <output-directory>" % sys.argv[0], file=sys.stderr)
        return 2
    out_dir = sys.argv[1]
    failures = 0
    seen = set()
    for name, func in SEEDS:
        try:
            if not NAME_RE.match(name) or name in seen:
                raise ValueError("bad or duplicate seed name: %s" % name)
            seen.add(name)
            data = func()
            if isinstance(data, str):
                data = data.encode("utf-8")
            if len(data) > MAX_SIZE:
                data = data[:MAX_SIZE]
            with open(os.path.join(out_dir, name), "wb") as fh:
                fh.write(data)
        except Exception:
            failures += 1
            print("seed %s failed:" % name, file=sys.stderr)
            traceback.print_exc()
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
```