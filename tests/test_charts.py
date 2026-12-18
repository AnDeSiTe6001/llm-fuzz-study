import csv
import json
import re

import build_doc
import build_report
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
    table = folder / "coverage.csv"
    report = stats.analyse(stats.load_curves(table), {"libarchive": 60, "cjson": 60}, stats.load_curves(table, "lines"))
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
    # 只數結果這一章：變更紀錄也可能寫到 Holm 校正
    results = re.search(r'<section id="results">(.*?)</section>', page, re.S)[1]
    assert results.count("Holm 校正後") == 1 and "只描述，不做檢定" in results


def test_distance_to_the_expert_corpus(tmp_path):
    make_results(tmp_path)
    rows = re.findall(r"<tr>(.*?)</tr>", results_page.expert_table(results_page.Results(tmp_path), "libarchive"))
    cells = [re.findall(r"<td[^>]*>(.*?)</td>", row) for row in rows[1:]]
    # 最終 branch 的中位數是起點加 34.5：第 20 秒找到 30 + 編號個，第 70 秒的超過時間限制
    assert [row[4] for row in cells] == ["34", "134", "314", "334"]
    assert cells[0][1] == "23.0"  # AUC：後 40 秒才多出 34.5 個，平均是 23 個；小目標顯示一位小數
    assert [row[5] for row in cells] == ["10.3%", "40.2%", "94.0%", "100.0%"]
    # 只有 C1 和 C2 和 C3 比較；C2 最高 318，C3 最低 331，所以 A12 是 0
    assert [row[6] for row in cells] == ["—", "0.00（0.00–0.00）", "0.00（0.00–0.00）", "—"]


def test_crash_table_counts_groups(tmp_path):
    row = {"runs": 10, "files": {"crash": 7, "timeout": 2}, "not_reproduced": 1,
           "crash": {"libarchive-1": 3, "libarchive-2": 1}, "ubsan": {"libarchive-3": 10}}
    (tmp_path / "crashes.json").write_text(json.dumps({"libarchive": {"C0": row}}), encoding="utf-8")
    cells = re.findall(r'<td class="num">([\d,]+)<', results_page.crash_table(tmp_path))
    assert cells == ["10", "7", "2", "2", "0", "1", "1"]


def test_stage_c_needs_neither_tests_nor_an_expert_corpus(tmp_path):
    (tmp_path / "coverage.csv").write_text("target,config,trial,t,lines,branches,functions,inputs\n" + "".join(
        f"libconfuse,{config},{trial},{t},0,{base + trial * t},0,1\n"
        for config, base in (("C0", 100), ("C2", 400)) for trial in (1, 2, 3) for t in (0, 10, 30)), encoding="utf-8")
    (tmp_path / "trials.csv").write_text("target,seconds\nlibconfuse,20\n", encoding="utf-8")
    page = results_page.render_stage_c(tmp_path)
    assert page.count("<figure") == 1 and "C3" not in page
    cells = re.findall(r'<td class="num">([^<]+)</td>', page[page.rindex("<table>"):])
    # 起點是種子的覆蓋數；第 30 秒的量測超過時間限制，不採計
    assert cells == ["3", "100", "120", "110–130", "3", "400", "420", "410–430"]
    assert not build_report.CHINESE.search(build_report.english(page))
    assert "還沒有執行" in results_page.render_stage_c(tmp_path / "missing")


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
