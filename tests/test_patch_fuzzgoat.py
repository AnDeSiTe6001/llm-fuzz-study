"""開關改寫的測試。用只有相關幾行的假原始碼，不需要下載 Fuzzgoat。"""


import pytest
from patch_fuzzgoat import EDITS, add_switches


def fake_source() -> list[str]:
    lines = [f"/* {number} */" for number in range(1, 1083)]
    for number, old, _ in EDITS:
        lines[number - 1] = f"  {old} // {number}"
    return lines


def test_only_the_listed_lines_change_and_line_numbers_stay_the_same():
    before = fake_source()
    after = add_switches("\n".join(before)).split("\n")
    assert len(after) == len(before)
    changed = [i + 1 for i, (old, new) in enumerate(zip(before, after, strict=True)) if old != new]
    assert changed == sorted(number for number, _, _ in EDITS)
    assert all("BUG_" in after[number - 1] for number in changed)


def test_unexpected_source_is_rejected():
    lines = fake_source()
    lines.insert(0, "/* 多了一行，後面全部錯開 */")
    with pytest.raises(ValueError, match="第 137 行"):
        add_switches("\n".join(lines))


def test_short_source_is_rejected():
    with pytest.raises(ValueError, match="第 137 行"):
        add_switches("int main(void) { return 0; }\n")
