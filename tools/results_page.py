"""把一組實驗的輸出（coverage.csv、stats.json、trials.csv、modules.json）變成 HTML。"""
from __future__ import annotations

import csv
import html
import json
from bisect import bisect_right
from collections import defaultdict
from pathlib import Path
from statistics import median, quantiles

import charts
import risk

CONFIGS = {"C0": "C0 最小種子", "C1": "C1 LLM 種子", "C2": "C2 LLM 種子＋字典", "C3": "C3 OSS-Fuzz 語料庫"}
METRICS = {"auc": "平均覆蓋的 branch 數（AUC）", "time_to_98": "達到 C3 種子覆蓋數 98% 的時間",
           "time_to_100": "追上 C3 種子覆蓋數的時間"}
TESTS = {"mann-whitney": "Mann-Whitney", "wilcoxon": "Wilcoxon（成對）"}
EFFECTS = ((0.71, "大"), (0.64, "中"), (0.56, "小"))  # A12 的慣用分級，和分析計畫相同
NAMES = {"cjson": "cJSON"}  # 圖表和表格上顯示的名稱，和報告的寫法一致
LOG_TIME = {"cjson"}  # 大部分的覆蓋率在前幾分鐘就達到，時間軸要用對數才看得出差別
POINTS = 90


class Results:
    """一個結果資料夾。"""

    def __init__(self, folder: Path):
        self.folder = folder
        if (folder / "stats.json").exists():
            self.stats = json.loads((folder / "stats.json").read_text(encoding="utf-8"))
            self.seconds = {target: settings["seconds"] for target, settings in self.stats.items()}
        else:  # Stage C 不做檢定
            with (folder / "trials.csv").open(newline="") as stream:
                self.seconds = {row["target"]: int(row["seconds"]) for row in csv.DictReader(stream)}
        self.curves: dict = defaultdict(lambda: defaultdict(lambda: defaultdict(list)))
        with (folder / "coverage.csv").open(newline="") as stream:
            for row in csv.DictReader(stream):
                trials = self.curves[row["target"]][row["config"]]
                trials[int(row["trial"])].append((int(row["t"]), int(row["branches"])))



def label(target: str) -> str:
    return NAMES.get(target, target)

def value_at(points: list[tuple[int, int]], seconds: float) -> int:
    """那個時間點的覆蓋數：最後一次量測的值。"""
    return points[bisect_right(points, seconds, key=lambda point: point[0]) - 1][1]


def spread_at(trials: dict[int, list], seconds: float) -> tuple[float, float, float]:
    """所有執行在那個時間點的四分位數和中位數。"""
    values = [value_at(points, seconds) for points in trials.values()]
    return tuple(quantiles(values, n=4, method="inclusive")) if len(values) > 1 else (values[0],) * 3


def curve_chart(results: Results, target: str) -> str:
    seconds, trials, log = results.seconds[target], results.curves[target], target in LOG_TIME
    steps = (index / (POINTS - 1) for index in range(POINTS))
    times = sorted({round(seconds ** step if log else seconds * step) for step in steps})
    configs = [config for config in CONFIGS if config in trials]
    bands = []
    for config in configs:
        low, middle, high = zip(*(spread_at(trials[config], t) for t in times), strict=True)
        bands.append(charts.Band(config.lower(), CONFIGS[config], list(low), list(middle), list(high)))
    picks = [t for t in (0, 10, 60, 300, 600, 1800, 3600, 5400, 7200) if t <= seconds]
    rows = charts.table(["時間", *configs], [[charts.time_label(t) if t else "種子", *(
        f"{spread_at(trials[config], t)[1]:,.0f}" for config in configs)] for t in picks])
    count = min(len(trials[config]) for config in configs)
    return charts.curves(f"{label(target)}：覆蓋的 branch 數", f"線是 {count} 次執行的中位數，色帶是第 25 到 75 百分位"
                         + ("；時間軸是對數" if log else ""), times, bands, log, rows)


def auc_digits(settings: dict) -> int:
    """cJSON 的差距不到 1 個 branch，要多顯示一位小數。"""
    return 1 if settings["goals"]["100"] < 1000 else 0


def metric_chart(results: Results, target: str, name: str) -> str:
    settings = results.stats[target]
    seconds, late, digits = settings["seconds"], name != "auc", auc_digits(settings)

    def show(value: float) -> str:
        if not late:
            return f"{value:,.{digits}f}"
        return "未達到" if value > seconds else charts.time_label(value) if value else "開始時"

    rows = []
    for config, summary in settings["metrics"][name].items():
        labels = [f"{config} 第 {trial} 次" for trial in sorted(results.curves[target][config])]
        rows.append(charts.Row(config.lower(), CONFIGS[config], list(zip(labels, summary["values"], strict=True)),
                               summary["median"]))
    note = "每個點是一次執行，直線是中位數" + ("；越左邊越快；只描述，不檢定" if late else "")
    return charts.dots(f"{label(target)}：{METRICS[name]}", note, rows, late, show,
                       [*(t for t in (1, 10, 60, 600) if t < seconds / 2), seconds + 1] if late else None)


def reached(results: Results, target: str) -> list[str]:
    """C0 到 C2 至少有一次執行達到的時間指標；全部沒達到的圖沒有資訊。"""
    settings = results.stats[target]
    return [name for name in METRICS if name != "auc" and any(
        value <= settings["seconds"] for config in ("C0", "C1", "C2")
        for value in settings["metrics"][name][config]["values"])]


def effect(a12: float) -> str:
    return next((name for limit, name in EFFECTS if max(a12, 1 - a12) >= limit), "可忽略")


def test_table(results: Results, target: str) -> str:
    """三個事先決定的比較。"""
    if reason := results.stats[target]["not_tested"]:
        return f"<p>{html.escape(reason)}。</p>"
    rows = []
    for row in results.stats[target]["tests"]:
        low, high = row["a12_ci"]
        verdict = f"{row['better']} 較好" if row["p_holm"] < 0.05 else "沒有顯著差異"
        rows.append(f"<tr><td>{row['a']} 對 {row['b']}</td><td>{TESTS[row['test']]}</td>"
                    f'<td class="num">{row["p"]:.2g}</td><td class="num">{row["p_holm"]:.2g}</td>'
                    f'<td class="num">{row["a12"]:.2f}（{low:.2f}–{high:.2f}）</td>'
                    f"<td>{effect(row['a12'])}</td><td>{verdict}</td></tr>")
    return ('<div class="scroll"><table><thead><tr><th>比較</th><th>檢定</th><th class="num">p</th>'
            '<th class="num">Holm 校正後</th><th class="num">A12（95% 信賴區間）</th><th>效果量</th><th>結論</th></tr>'
            f'</thead><tbody>{"".join(rows)}</tbody></table></div>'
            f"<p>{row['a']} 和 {row['b']} 每組用相同的種子。{row['pairs']} 組中有 {row['higher']} 組 {row['a']} 較高，"
            f"每組差距的中位數是 {row['median_change']:+,.1f} 個 branch。</p>")


def expert_table(results: Results, target: str) -> str:
    """RQ2：離 C3 有多遠。只描述，不檢定。"""
    metrics = results.stats[target]["metrics"]
    distance = {(row["a"], row["metric"]): row for row in results.stats[target]["versus_c3"]}
    rows = []
    for config in metrics["auc"]:
        cells = ""
        for name, digits in (("auc", auc_digits(results.stats[target])), ("final", 0)):
            middle, expert = (metrics[name][which]["median"] for which in (config, "C3"))
            row = distance.get((config, name))
            effect_size = f"{row['a12']:.2f}（{row['a12_ci'][0]:.2f}–{row['a12_ci'][1]:.2f}）" if row else "—"
            cells += "".join(f'<td class="num">{cell}</td>' for cell in (
                f"{middle:,.{digits}f}", f"{middle / expert:.1%}", effect_size))
        rows.append(f"<tr><td>{CONFIGS[config]}</td>{cells}"
                    f'<td class="num">{metrics["final_lines"][config]["median"]:,.0f}</td></tr>')
    heads = "".join(f'<th class="num">{head}</th>' for head in (
        "AUC", "相對 C3", "A12 對 C3", "最終 branch", "相對 C3", "A12 對 C3", "最終 line"))
    return (f'<div class="scroll"><table><thead><tr><th>配置</th>{heads}</tr></thead><tbody>{"".join(rows)}</tbody>'
            "</table></div><p>都是中位數。和 C3 的差距只描述，不檢定。</p>")


def coverage_table(results: Results, target: str) -> str:
    """每種配置的起點和終點，給沒有 OSS-Fuzz 語料庫可以比較的目標用。"""
    rows = []
    for config, trials in results.curves[target].items():
        final = [value_at(points, results.seconds[target]) for points in trials.values()]
        cells = (len(trials), f"{median(points[0][1] for points in trials.values()):,.0f}",
                 f"{median(final):,.0f}", f"{min(final):,}–{max(final):,}")
        rows.append(f"<tr><td>{CONFIGS[config]}</td>"
                    + "".join(f'<td class="num">{cell}</td>' for cell in cells) + "</tr>")
    heads = "".join(f'<th class="num">{head}</th>' for head in (
        "執行次數", "種子的 branch", "最終 branch", "最低–最高"))
    return (f'<div class="scroll"><table><thead><tr><th>配置</th>{heads}</tr></thead><tbody>{"".join(rows)}</tbody>'
            "</table></div><p>種子和最終的 branch 數都是中位數。只描述，不檢定。</p>")


def crash_table(folder: Path) -> str:
    """triage/after_campaign.py 的 summary.json。只有次數；尚未公開的 crash 不寫細節。"""
    rows = []
    for target, configs in json.loads((folder / "crashes.json").read_text(encoding="utf-8")).items():
        for config, row in configs.items():
            counts = (row["runs"], row["files"].get("crash", 0), len(row["crash"]), row["files"].get("timeout", 0),
                      row["files"].get("oom", 0), row["not_reproduced"], len(row["ubsan"]))
            rows.append(f"<tr><td>{label(target)}</td><td>{config}</td>"
                        + "".join(f'<td class="num">{count:,}</td>' for count in counts) + "</tr>")
    heads = "".join(f'<th class="num">{head}</th>' for head in (
        "執行次數", "crash 檔", "crash 群數", "逾時檔", "記憶體超量檔", "沒有重現", "UBSan 群數"))
    return (f'<div class="scroll"><table><thead><tr><th>目標</th><th>配置</th>{heads}</tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table></div>')


def module_table(results: Results, root: Path) -> str:
    """每種格式的 branch 覆蓋率，依開跑前的風險分數排列。"""
    table = json.loads((root / "results/risk/risk.json").read_text(encoding="utf-8"))["libarchive"]
    raw = json.loads((root / "results/risk/risk_data.json").read_text(encoding="utf-8"))
    files = {row["module"]: [path.rsplit("/", 1)[-1] for path in row["files"]]
             for row in raw["complexity"]["libarchive"]}
    runs = defaultdict(list)
    for name, modules in json.loads((results.folder / "modules.json").read_text(encoding="utf-8"))["runs"].items():
        target, config, _ = name.split("/")
        if target == "libarchive":
            runs[config].append(modules)
    rows = []
    for name, row in sorted(table.items(), key=lambda item: (-risk.score("libarchive", item[1]), item[0])):
        own = [path for module in risk.MODULES["libarchive"][name] for path in files[module]]
        cells = ""
        for config in runs:
            share = 100 * median(sum(run[path][1][0] for path in own) / sum(run[path][1][1] for path in own)
                                 for run in runs[config])
            cells += f'<td class="num heat" style="--v:{share:.0f}">{share:.0f}%</td>'
        rows.append(f"<tr><td><code>{html.escape(name)}</code></td><td>{risk_name(row)}</td>{cells}</tr>")
    heads = "".join(f'<th class="num">{config}</th>' for config in runs)
    return (f'<div class="scroll"><table><thead><tr><th>格式</th><th>風險</th>{heads}</tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table></div>')


def risk_name(row: dict) -> str:
    return {"high": "高", "medium": "中", "low": "低"}[risk.level("libarchive", row)]


def render(root: Path, folder: Path) -> str:
    """整頁結果。還沒有資料時只說明狀態。"""
    if not (folder / "stats.json").exists():
        return "<p>主實驗還沒有完成。完成之後，這裡會列出覆蓋率曲線、檢定結果和每種格式的覆蓋率。</p>"
    results = Results(folder)
    parts = []
    if folder.name != "main":
        parts.append(f"<blockquote>這裡顯示的是 {html.escape(folder.name)} 的資料，不是主實驗的結果。</blockquote>")
    for target in results.stats:
        parts += [f"<h2>{label(target)}</h2>", curve_chart(results, target), metric_chart(results, target, "auc"),
                  test_table(results, target)]
        parts += [metric_chart(results, target, name) for name in reached(results, target)]
        parts += ["<h3>和 OSS-Fuzz 語料庫的差距（RQ2）</h3>", expert_table(results, target)]
    if "libarchive" in results.stats:
        parts += ["<h2>libarchive 每種格式的 branch 覆蓋率</h2>", module_table(results, root)]
    if (folder / "crashes.json").exists():
        parts += ["<h2>crash、逾時和未定義行為</h2>", crash_table(folder)]
    return "\n".join(parts)


def render_stage_c(folder: Path) -> str:
    if not (folder / "coverage.csv").exists():
        return "<p>還沒有執行。主實驗量測完之後才開始。</p>"
    results = Results(folder)
    parts = [part for target in results.curves
             for part in (curve_chart(results, target), coverage_table(results, target))]
    if (folder / "crashes.json").exists():
        parts.append(crash_table(folder))
    return "\n".join(parts)
