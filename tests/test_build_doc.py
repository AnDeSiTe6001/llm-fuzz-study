import pytest
from build_doc import ROOT, DocError, inline, load_change, markdown, render
from conftest import CHANGE


def test_rebuild_is_byte_identical():
    assert render(ROOT) == render(ROOT)


def test_committed_page_matches_sources():
    assert (ROOT / "docs/index.html").read_bytes() == render(ROOT).encode("utf-8")


def test_html_in_source_is_escaped():
    assert inline("a < b & `<script>`") == "a &lt; b &amp; <code>&lt;script&gt;</code>"


def test_inline_markup():
    assert inline("**粗 `x` 體**") == "<strong>粗 <code>x</code> 體</strong>"
    assert 'href="https://github.com/AnDeSiTe6001/llm-fuzz-study/issues/12"' in inline("見 #12")
    assert "issues" not in inline("`#12` 和 a#12")
    other = "https://github.com/libarchive/libarchive/issues/3789"
    assert inline(f"[libarchive #3789]({other})") == f'<a href="{other}">libarchive #3789</a>'
    assert "/blob/main/targets.toml" in inline("[設定](repo:targets.toml)")


def test_wrapped_chinese_lines_join_without_space():
    assert markdown("第一行，\n第二行\nabc\ndef") == "<p>第一行，第二行 abc def</p>"


def test_nested_list():
    assert markdown("- 甲\n  續行\n  - 乙\n- 丙") == "<ul><li>甲續行<ul><li>乙</li></ul></li><li>丙</li></ul>"


def test_table_alignment_and_column_check():
    page = markdown("| 名稱 | 數量 |\n|---|---:|\n| 甲 | 3 |")
    assert "<td class=num>3</td>" in page
    with pytest.raises(DocError, match="欄數"):
        markdown("| a | b |\n|---|---|\n| 1 |")


@pytest.mark.parametrize("text", ["```\n沒有結尾", "{{missing}}"])
def test_broken_source_is_reported(text):
    with pytest.raises(DocError):
        markdown(text)


def test_change_note_is_read(tmp_path):
    path = tmp_path / "1-x.md"
    path.write_text(CHANGE, encoding="utf-8")
    assert load_change(path).issue == 1


@pytest.mark.parametrize(("name", "old", "new", "message"), [
    ("1-x.md", "**怎麼驗證**", "驗證", "怎麼驗證"),
    ("1-x.md", "date: 2026-12-17", "date: 12/17", "YYYY-MM-DD"),
    ("1-x.md", "title: 測試用的更動\n", "", "title"),
    ("2-x.md", "", "", "檔名"),
])
def test_incomplete_change_note_is_rejected(tmp_path, name, old, new, message):
    path = tmp_path / name
    path.write_text(CHANGE.replace(old, new) if old else CHANGE, encoding="utf-8")
    with pytest.raises(DocError, match=message):
        load_change(path)
