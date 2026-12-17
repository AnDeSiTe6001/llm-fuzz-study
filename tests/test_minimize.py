"""縮小 crash 的測試，用假的目標代替真正執行，不需要 Docker。"""

from pathlib import Path

import minimize
import pytest

from triage import Target

TARGET = Target("fake", Path("fake_fuzzer"), ("/src/fake",))


def bug(data: bytes) -> str | None:
    """假的目標：[] 是一個 bug，"" 是另一個，而且先碰到 [] 就看不到 ""。"""
    if b"[]" in data:
        return "use_after_free"
    return "invalid_free" if b'""' in data else None


@pytest.fixture
def fake_target(monkeypatch):
    """換掉實際執行目標的部分，並指定 libFuzzer 會縮出什麼。"""

    def use(libfuzzer_result):
        def triage_file(target, path):
            name = bug(path.read_bytes())
            return {"error": name or "no-crash", "bucket": name, "fine": name}, ""

        monkeypatch.setattr(minimize, "triage_file", triage_file)
        monkeypatch.setattr(minimize, "minimize_with_libfuzzer", lambda *args: libfuzzer_result)

    return use


def test_removes_every_byte_that_is_not_needed():
    def is_same_bug(data):
        return b'{"' in data and b"}" in data

    data = b'[1, 2, {"key": [true, false]}, "tail"]'
    assert minimize.remove_bytes(data, is_same_bug, seconds=10) == b'{"}'


def test_stops_when_time_is_up():
    data = b"x" * 1000
    assert minimize.remove_bytes(data, lambda d: True, seconds=-1) == data


def test_starts_again_from_the_original_when_libfuzzer_found_another_bug(fake_target):
    fake_target(libfuzzer_result=b"[]")
    smallest, summary = minimize.minimize(TARGET, b'[[1], ["" ]]', seconds=10)
    assert smallest == b'""'
    assert summary["bucket"] == "invalid_free"
    assert summary["libfuzzer"] == {"size": 2, "fine": "use_after_free", "kept": False}


def test_continues_from_the_libfuzzer_result_when_the_bug_is_the_same(fake_target):
    fake_target(libfuzzer_result=b'x""y')
    smallest, summary = minimize.minimize(TARGET, b'[[1], ["" ]]', seconds=10)
    assert smallest == b'""'
    assert summary["libfuzzer"]["kept"] is True


def test_works_without_a_libfuzzer_result(fake_target):
    fake_target(libfuzzer_result=None)
    smallest, summary = minimize.minimize(TARGET, b'[""]', seconds=10)
    assert smallest == b'""'
    assert summary["libfuzzer"] is None


def test_input_that_does_not_crash_is_rejected(fake_target):
    fake_target(libfuzzer_result=None)
    with pytest.raises(ValueError, match="沒有造成 crash"):
        minimize.minimize(TARGET, b"[1]", seconds=10)
