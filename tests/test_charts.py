import csv
import json
import re

import build_doc
import charts
import results_page
import stats


def test_ticks_cover_the_data_with_round_numbers():
    assert charts.nice_ticks(0, 13_724) == [0, 5000, 10_000, 15_000]
    assert charts.nice_ticks(0, 484) == [0, 100, 200, 300, 400, 500]
    assert charts.nice_ticks(5900, 13_900) == [4000, 6000, 8000, 10_000, 12_000, 14_000]
    assert len(charts.nice_ticks(484, 484)) >= 2  # 全部的值都相同時也要有範圍


def test_labels_are_pushed_apart_in_order():
    placed = charts.spread([100, 50, 102], gap=16, bottom=110)
    assert placed[1] < placed[0] < placed[2] <= 110
    assert placed[2] - placed[0] >= 16


def test_curve_value_is_the_last_measurement():
    points = [(0, 10), (5, 20), (30, 25)]
    assert [results_page.value_at(points, t) for t in (0, 4, 5, 29, 999)] == [10, 10, 20, 20, 25]


def make_results(folder):
    """兩個目標、四種配置的小資料。libarchive 的次數夠做檢定，cjson 不夠。"""
    with (folder / "coverage.csv").open("w", newline="") as stream:
        table = csv.writer(stream)
        table.writerow(["target", "config", "trial", "t", "lines", "branches", "functions", "inputs"])
        for target in ("libarchive", "cjson"):
            for number, config in enumerate(("C0", "C1", "C2", "C3")):
                for trial in range(1, 9 if target == "libarchive" else 3):
                    for t, gain in ((0, 0), (20, 30 + trial), (70, 40)):
                        table.writerow([target, config, trial, t, 0, 100 * number + gain, 0, 1])
    plan = {"libarchive": {"seconds": 60, "threshold": None}, "cjson": {"seconds": 60, "threshold": 250}}
    report = stats.analyse(stats.load_curves(folder / "coverage.csv"), plan)
    (folder / "stats.json").write_text(json.dumps(report), encoding="utf-8")
    names = {path.rsplit("/", 1)[-1] for row in json.loads(
        (build_doc.ROOT / "results/risk/risk_data.json").read_text(encoding="utf-8"))["complexity"]["libarchive"]
        for path in row["files"]}
    runs = {f"libarchive/{config}/{trial}": {name: [[1, 2], [1, 4], [1, 1]] for name in names}
            for config in ("C0", "C1", "C2", "C3") for trial in (1, 2)}
    (folder / "modules.json").write_text(json.dumps({"columns": [], "runs": runs}), encoding="utf-8")


def test_results_page_shows_every_chart_and_stays_the_same(tmp_path):
    make_results(tmp_path)
    page = build_doc.render(results=tmp_path)
    assert page == build_doc.render(results=tmp_path)
    assert page.count('<figure class="chart">') == 4 and "pointermove" in page
    assert "nan" not in page.lower().replace("finance", "")
    for packed in re.findall(r'<script type="application/json">(.*?)</script>', page):
        data = json.loads(packed)
        assert data["points"] and all(len(point[3]) == len(data["names"]) for point in data["points"])
    # 沒有達到門檻的執行要寫明，不能當成一個普通的秒數
    assert "未達到" in page
    assert page.count("Holm 校正後") == 1 and "只描述，不做檢定" in page


def test_page_without_results_says_so(tmp_path):
    page = results_page.render(build_doc.ROOT, tmp_path)
    assert "還沒有完成" in page and "<figure" not in page
