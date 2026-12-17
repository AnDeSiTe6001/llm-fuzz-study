"""分群規則的測試。tests/logs/ 是在固定版本的 base-builder 裡擷取的真實報告，不需要 Docker。"""

from pathlib import Path

import pytest

from triage import _clean_name, _collapse_cycles, classify, parse_report

LOGS = Path(__file__).with_name("logs")
FREE = ["json_value_free_ex", "json_value_free"]
PARSE = ["json_parse_ex", "json_parse"]
HARNESS = "LLVMFuzzerTestOneInput"  # 範例程式的 harness 也在原始碼資料夾裡，所以會留下

# 紀錄檔 → (目標, 錯誤類型, 讀或寫, 函式, 位置)
EXPECTED = {
    "use_after_free": ("fuzzgoat", "heap-use-after-free", "READ", PARSE, "fuzzgoat.c:643"),
    "heap_overflow_read": ("fuzzgoat", "heap-buffer-overflow", "READ", FREE, "fuzzgoat.c:258"),
    "over_read_true": ("fuzzgoat", "heap-buffer-overflow", "READ", PARSE, "fuzzgoat.c:718"),
    "over_read_escape": ("fuzzgoat", "heap-buffer-overflow", "READ", PARSE, "fuzzgoat.c:425"),
    "bad_free": ("fuzzgoat", "bad-free", "", ["default_free", *FREE], "fuzzgoat.c:85"),
    "segv_null": ("fuzzgoat", "SEGV-null", "READ", FREE, "fuzzgoat.c:298"),
    "segv_wild_read": ("fuzzgoat", "SEGV-wild", "", FREE, "fuzzgoat.c:224"),
    "ubsan_integer_overflow": ("fuzzgoat", "signed-integer-overflow", "", PARSE, "fuzzgoat.c:880"),
    "ubsan_null": ("fuzzgoat", "null-pointer-use", "", FREE, "fuzzgoat.c:298"),
    "ubsan_build_abort": (
        "fuzzgoat",
        "deadly-signal",
        "",
        ["default_free", *FREE],
        "fuzzgoat.c:85",
    ),
    "double_free": (
        "sample",
        "double-free",
        "",
        ["free_item", "free_twice", HARNESS],
        "sample_crashes.c:33",
    ),
    "leak": ("sample", "leak", "", ["new_item", "leak_item", HARNESS], "sample_crashes.c:28"),
    "heap_overflow_write": (
        "sample",
        "heap-buffer-overflow",
        "WRITE",
        ["write_past_end", HARNESS],
        "sample_crashes.c:52",
    ),
    "segv_wild_write": (
        "sample",
        "SEGV-wild",
        "WRITE",
        ["write_to", HARNESS],
        "sample_crashes.c:58",
    ),
    "segv_no_address": ("sample", "SEGV-wild", "", ["write_to", HARNESS], "sample_crashes.c:58"),
    "stack_overflow": ("sample", "stack-overflow", "", ["parse_list", "parse_value"], None),
    "exit": ("sample", "fuzz-target-exited", "", [HARNESS], "sample_crashes.c:93"),
    "abort": ("sample", "deadly-signal", "", [HARNESS], "sample_crashes.c:94"),
    "timeout": ("sample", "timeout", "", [], None),
    "oom_single_malloc": ("sample", "out-of-memory", "", [], None),
    "oom_rss": ("sample", "out-of-memory", "", [], None),
}


def read_log(name: str) -> str:
    return (LOGS / f"{name}.txt").read_text(encoding="utf-8")


def classify_log(text: str, target: str) -> dict:
    return classify(parse_report(text), target, f"{target}_fuzzer", (f"/src/{target}",))


def classify_name(name: str) -> dict:
    return classify_log(read_log(name), EXPECTED[name][0])


@pytest.mark.parametrize("name", EXPECTED)
def test_real_report(name):
    result = classify_name(name)
    actual = (result["error"], result["access"], result["functions"], result["location"])
    assert actual == EXPECTED[name][1:]


@pytest.mark.parametrize("name", ["no_crash", "silent_exit"])
def test_log_without_report(name):
    assert parse_report(read_log(name)) is None


def test_every_log_is_tested():
    logs = {path.stem for path in LOGS.glob("*.txt")}
    assert logs == {*EXPECTED, "no_crash", "silent_exit"}


def test_no_crash_has_no_bucket():
    result = classify(None, "fuzzgoat", "fuzzgoat_fuzzer", ("/src/fuzzgoat",))
    assert result["error"] == "no-crash"
    assert result["bucket"] is None


def test_key_format_is_stable():
    """分群鍵會寫進迴歸測試和報告，格式改變就等於舊資料全部失效。"""
    result = classify_name("use_after_free")
    assert result["key"] == "fuzzgoat|heap-use-after-free|READ|json_parse_ex|json_parse|"
    assert result["bucket"] == "b4748fb5d503"
    assert result["fine"] == "b4748fb5d503@fuzzgoat.c:643"


def test_null_and_wild_pointers_are_different_buckets():
    null, wild = classify_name("segv_null"), classify_name("segv_wild_read")
    assert null["functions"] == wild["functions"]
    assert null["bucket"] != wild["bucket"]


def test_wild_pointer_bucket_does_not_depend_on_the_address():
    """同一行寫入，ASan 對合法範圍內的位址印 WRITE，對不合法的位址卻印 READ。"""
    assert "caused by a READ memory access" in read_log("segv_no_address")
    with_address, without = classify_name("segv_wild_write"), classify_name("segv_no_address")
    assert with_address["bucket"] == without["bucket"]


def test_stack_overflow_bucket_does_not_depend_on_where_it_stopped():
    """互相遞迴時，同一個檔案每次停在不同函式；拿掉最上面一層就是另一種情形。"""
    log = read_log("stack_overflow")
    frames = [line for line in log.splitlines(keepends=True) if line.startswith("    #")]
    assert " in parse_value " in frames[0] or " in parse_list " in frames[0]
    stopped_one_call_earlier = log.replace(frames[0], "")
    original, other = classify_log(log, "sample"), classify_log(stopped_one_call_earlier, "sample")
    assert original["fine"] == other["fine"]


def test_fine_key_separates_lines_in_the_same_function():
    first, second = classify_name("over_read_true"), classify_name("over_read_escape")
    assert first["bucket"] == second["bucket"]
    assert first["fine"] != second["fine"]


def test_only_the_first_stack_is_used():
    """new_value 只出現在「在哪裡釋放」的堆疊，不可以進入分群鍵。"""
    log = read_log("use_after_free")
    assert " in new_value " in log
    assert "new_value" not in classify_log(log, "fuzzgoat")["key"]


def test_harness_name_is_used_when_no_function_is_in_the_source_root():
    report = parse_report(read_log("use_after_free"))
    result = classify(report, "fuzzgoat", "fuzzgoat_fuzzer", ("/src/fuzz",))
    assert result["key"] == "fuzzgoat|heap-use-after-free|READ|fuzzgoat_fuzzer||"
    assert result["functions"] == []


def test_sanitizer_report_cut_off_before_the_summary():
    log = read_log("use_after_free").split("SUMMARY:")[0]
    assert classify_log(log, "fuzzgoat")["error"] == "truncated-report"


def test_libfuzzer_report_cut_off_after_the_header():
    """沒有 ASan 時，重複釋放會弄壞堆積，libFuzzer 有時印完標題就當掉。"""
    header = "ERROR: libFuzzer: deadly signal\n"
    log = read_log("ubsan_build_abort")
    result = classify_log(log[: log.index(header) + len(header)], "fuzzgoat")
    assert result["error"] == "deadly-signal"
    assert result["functions"] == []


def test_frame_without_a_line_number():
    """開最佳化時，編譯器合併過的程式碼只有檔名，沒有行號。"""
    log = read_log("bad_free").replace("fuzzgoat.c:85:4", "fuzzgoat.c")
    assert classify_log(log, "fuzzgoat")["location"] == "fuzzgoat.c"


@pytest.mark.parametrize(
    ("names", "expected"),
    [
        ("f f f g", "f g"),
        ("a b a b a b c", "a b c"),
        ("copy a b a b", "copy a b"),
        ("a b c", "a b c"),
    ],
)
def test_recursion_is_counted_once(names, expected):
    assert _collapse_cycles(names.split()) == expected.split()


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("free_codes", "free_codes"),
        ("parse.part.0", "parse"),
        ("parse.cold", "parse"),
        ("archive::read(unsigned char const*, unsigned long)", "archive::read"),
        ("(anonymous namespace)::read(int)", "anonymous::read"),
    ],
)
def test_clean_name(name, expected):
    assert _clean_name(name) == expected
