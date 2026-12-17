"""英文報告不能混入中文標籤；姓名和學號只能出現在不進 repo 的版本。"""
import build_report
import pytest
from build_doc import ROOT, DocError


def test_labels_become_english():
    assert build_report.english("<p>線是 10 次執行的中位數，色帶是第 25 到 75 百分位</p>") == \
        "<p>Line: median of 10 runs. Band: 25th to 75th percentile</p>"
    pairs = "C2 和 C1 每組用相同的種子。10 組中有 7 組 C2 較高，每組差距的中位數是 +1.0 個 branch。"
    assert build_report.english(pairs) == ("C2 and C1 use the same seeds in each pair. "
                                           "C2 is higher in 7 of 10 pairs; the median difference is +1.0 branches.")
    assert build_report.english("<td>C2 較好</td><td>1.5 小時</td>") == "<td>C2 better</td><td>1.5 h</td>"


def test_unknown_chinese_label_is_an_error():
    with pytest.raises(DocError, match="新的標籤"):
        build_report.english("<th>新的標籤</th>")


def test_name_only_appears_in_the_private_version(monkeypatch, tmp_path):
    private = tmp_path / "private.toml"
    private.write_text('name = "Test Person"\nstudent_id = "X-1"\n', encoding="utf-8")
    monkeypatch.setattr(build_report, "ROOT", tmp_path)
    assert "Test Person, X-1" in build_report.cover(private=True)
    assert "Test Person" not in build_report.cover(private=False)
    assert build_report.destination("slides", private=False, draft=False) == tmp_path / "report/slides.pdf"
    with pytest.raises(DocError, match="group_id"):
        build_report.destination("report", private=True, draft=False)
    private.write_text('group_id = "Group_7"\n', encoding="utf-8")
    assert build_report.destination("report", private=True, draft=False) == tmp_path / "out/Group_7_FinalReport.pdf"


@pytest.mark.parametrize("kind", ["report", "slides"])
def test_every_report_renders_in_english(kind):
    text = build_report.page(kind, ROOT / "results/main", private=False)
    assert not build_report.CHINESE.search(text.split("</style>")[1])


def test_slides_have_one_section_per_page():
    source = (ROOT / "report/slides.md").read_text(encoding="utf-8")
    text = build_report.page("slides", ROOT / "results/main", private=False)
    assert text.count('<section class="slide">') == source.count("\n---\n") + 1
