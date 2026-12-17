#!/usr/bin/env python3
"""依 analysis_plan.md 比較四種配置。只用標準函式庫，所有 p 值都是精確值。

SciPy 的 mannwhitneyu 遇到同分會改用常態近似，樣本只有 10 個時會算出過小的 p 值，所以自己計算。
"""
from __future__ import annotations

import argparse
import csv
import json
import random
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median, quantiles

COMPARISONS = (("C1", "C0"), ("C2", "C0"), ("C2", "C1"))
EPSILON = 1e-9


# ---------- 檢定 ----------

def doubled_ranks(values: list[float]) -> list[int]:
    """名次的兩倍。同分取平均名次，乘以 2 之後一定是整數，可以精確計數。"""
    count, result, below = Counter(values), {}, 0
    for value in sorted(count):
        result[value] = 2 * below + count[value] + 1
        below += count[value]
    return [result[value] for value in values]


def two_sided(distribution: Counter, observed: int) -> float:
    """離平均至少和觀察值一樣遠的機率。"""
    total = sum(distribution.values())
    center = sum(value * ways for value, ways in distribution.items()) / total
    extreme = sum(ways for value, ways in distribution.items()
                  if abs(value - center) >= abs(observed - center) - EPSILON)
    return extreme / total


def mann_whitney(a: list[float], b: list[float]) -> float:
    """兩組獨立樣本的精確雙尾 p 值：列舉所有分組方式的名次和。"""
    ranks = doubled_ranks([*a, *b])
    sums = [Counter() for _ in range(len(a) + 1)]  # sums[k][s]：選 k 個、名次和為 s 的方法數
    sums[0][0] = 1
    for rank in ranks:
        for size in range(len(a), 0, -1):
            for total, ways in sums[size - 1].items():
                sums[size][total + rank] += ways
    return two_sided(sums[len(a)], sum(ranks[:len(a)]))


def wilcoxon(pairs: list[tuple[float, float]]) -> float:
    """成對樣本的精確雙尾 p 值：列舉所有正負號。差為 0 的配對不提供方向，去掉。"""
    differences = [a - b for a, b in pairs if a != b]
    if not differences:
        return 1.0
    ranks = doubled_ranks([abs(difference) for difference in differences])
    distribution = Counter({0: 1})
    for rank in ranks:
        distribution = distribution + Counter({total + rank: ways for total, ways in distribution.items()})
    return two_sided(distribution, sum(rank for rank, d in zip(ranks, differences, strict=True) if d > 0))


def holm(values: list[float]) -> list[float]:
    """Holm 校正後的 p 值，順序和輸入相同。"""
    adjusted, largest = [0.0] * len(values), 0.0
    for step, index in enumerate(sorted(range(len(values)), key=values.__getitem__)):
        largest = max(largest, min(1.0, values[index] * (len(values) - step)))
        adjusted[index] = largest
    return adjusted


def a12(a: list[float], b: list[float]) -> float:
    """Vargha-Delaney A12：隨機各取一個，a 比 b 大的機率，平手算一半。"""
    return sum((x > y) + 0.5 * (x == y) for x in a for y in b) / (len(a) * len(b))


def a12_interval(a: list[float], b: list[float], rounds: int = 10_000, seed: int = 2026) -> tuple[float, float]:
    """A12 的 95% bootstrap 信賴區間。"""
    draw = random.Random(seed)
    values = sorted(a12(draw.choices(a, k=len(a)), draw.choices(b, k=len(b))) for _ in range(rounds))
    return values[round(0.025 * rounds)], values[round(0.975 * rounds) - 1]


# ---------- 指標 ----------

def auc(points: list[tuple[int, int]], seconds: int) -> float:
    """整段時間的平均覆蓋數。兩個時間點之間維持前一個值。"""
    ends = [time for time, _ in points[1:]] + [seconds]
    return sum(value * (end - start) for (start, value), end in zip(points, ends, strict=True)) / seconds


def time_to(points: list[tuple[int, int]], threshold: int, seconds: int) -> int:
    """第一次達到門檻的秒數。時間內沒有達到就記為 seconds + 1，排名一定最後。"""
    return next((time for time, value in points if value >= threshold), seconds + 1)


def summary(values: list[float]) -> dict:
    low, _, high = quantiles(values, n=4, method="inclusive") if len(values) > 1 else (values[0],) * 3
    return {"n": len(values), "median": median(values), "q1": low, "q3": high, "values": values}


def compare(by_config: dict[str, dict[int, float]], larger_is_better: bool) -> list[dict]:
    """三組事先決定的比較。A12 一律表示「前者較好」的機率。"""
    sign = 1 if larger_is_better else -1
    rows = []
    for first, second in COMPARISONS:
        a, b = by_config[first], by_config[second]
        if (first, second) == ("C2", "C1"):
            # 同一個 trial 用同一組種子，只差字典，所以成對比較
            shared = sorted(a.keys() & b.keys())
            test, p = "wilcoxon", wilcoxon([(a[trial], b[trial]) for trial in shared])
        else:
            test, p = "mann-whitney", mann_whitney(list(a.values()), list(b.values()))
        better = [sign * value for value in a.values()], [sign * value for value in b.values()]
        rows.append({"a": first, "b": second, "test": test, "p": p, "a12": a12(*better),
                     "a12_ci": a12_interval(*better)})
    for row, adjusted in zip(rows, holm([row["p"] for row in rows]), strict=True):
        row["p_holm"] = adjusted
    return rows


def load_curves(path: Path) -> dict:
    """{目標: {配置: {trial: [(秒, branch 數), ...]}}}"""
    curves: dict = defaultdict(lambda: defaultdict(lambda: defaultdict(list)))
    with path.open(newline="") as stream:
        for row in csv.DictReader(stream):
            curves[row["target"]][row["config"]][int(row["trial"])].append((int(row["t"]), int(row["branches"])))
    return curves


def analyse(curves: dict, plan: dict) -> dict:
    """plan 是 {目標: {"seconds": 秒數, "threshold": branch 門檻或 None}}。有門檻就以達到門檻的時間為主要指標。"""
    report = {}
    for target, settings in plan.items():
        seconds, threshold = settings["seconds"], settings.get("threshold")
        metrics = {"auc": lambda points, s=seconds: auc(points, s), "final": lambda points: points[-1][1]}
        if threshold:
            metrics["time_to_threshold"] = lambda points, s=seconds, g=threshold: time_to(points, g, s)
        # 最後一個 job 會超過時間限制，超過的長短每次不同，所以只採計時間內寫入的輸入
        inside = {config: {trial: [point for point in points if point[0] <= seconds]
                           for trial, points in sorted(trials.items())}
                  for config, trials in sorted(curves[target].items())}
        values = {name: {config: {trial: metric(points) for trial, points in trials.items()}
                         for config, trials in inside.items()}
                  for name, metric in metrics.items()}
        primary = "time_to_threshold" if threshold else "auc"
        report[target] = {
            **settings, "primary": primary,
            "metrics": {name: {config: summary(list(trials.values())) for config, trials in by_config.items()}
                        for name, by_config in values.items()},
            "tests": compare(values[primary], larger_is_better=primary != "time_to_threshold"),
            # RQ2 只描述和 C3 的差距，不做檢定
            "versus_c3": [{"a": config, "b": "C3", "metric": name,
                           "a12": a12(list(values[name][config].values()), list(values[name]["C3"].values())),
                           "a12_ci": a12_interval(list(values[name][config].values()),
                                                  list(values[name]["C3"].values()))}
                          for name in ("auc", "final") for config in ("C1", "C2")],
        }
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("folder", type=Path, help="含有 coverage.csv 的資料夾，結果寫到同一處的 stats.json")
    parser.add_argument("--plan", type=Path, default=Path(__file__).with_name("analysis.json"))
    args = parser.parse_args()
    report = analyse(load_curves(args.folder / "coverage.csv"), json.loads(args.plan.read_text(encoding="utf-8")))
    (args.folder / "stats.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
