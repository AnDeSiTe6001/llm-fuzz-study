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
            for config, base in (("C0", 0), ("C1", 100), ("C2", 280), ("C3", 300)):
                for trial in range(1, 9 if target == "libarchive" else 3):
                    for t, gain in ((0, 0), (20, 30 + trial), (70, 40)):
                        table.writerow([target, config, trial, t, 0, base + gain, 0, 1])
    report = stats.analyse(stats.load_curves(folder / "coverage.csv"), {"libarchive": 60, "cjson": 60})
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
    # 每個目標：曲線、AUC、達到 C3 種子 98% 和 100% 的時間
    assert page.count('<figure class="chart">') == 8 and "pointermove" in page
    assert "nan" not in page.lower().replace("finance", "")
    for packed in re.findall(r'<script type="application/json">(.*?)</script>', page):
        data = json.loads(packed)
        assert data["points"] and all(len(point[3]) == len(data["names"]) for point in data["points"])
    # 時間內沒有達到的執行要寫明，不能當成一個普通的秒數
    assert "未達到" in page
    assert page.count("Holm 校正後") == 1 and "只描述，不做檢定" in page


def test_goals_that_no_run_reached_are_not_drawn(tmp_path):
    make_results(tmp_path)
    data = json.loads((tmp_path / "stats.json").read_text(encoding="utf-8"))
    for config in ("C0", "C1", "C2"):
        data["cjson"]["metrics"]["time_to_100"][config]["values"] = [61, 61]
    (tmp_path / "stats.json").write_text(json.dumps(data), encoding="utf-8")
    assert build_doc.render(results=tmp_path).count('<figure class="chart">') == 7


def test_page_without_results_says_so(tmp_path):
    page = results_page.render(build_doc.ROOT, tmp_path)
    assert "還沒有完成" in page and "<figure" not in page
