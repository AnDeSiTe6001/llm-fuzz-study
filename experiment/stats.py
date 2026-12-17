#!/usr/bin/env python3
"""依 analysis_plan.md 比較四種配置。只用標準函式庫，所有 p 值都是精確值。

SciPy 的 mannwhitneyu 遇到同分會改用常態近似，樣本只有 10 個時會算出過小的 p 值，所以自己計算。
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median, quantiles

COMPARISONS = (("C1", "C0"), ("C2", "C0"), ("C2", "C1"))
MIN_RUNS, MIN_PAIRS = 5, 7  # 低於分析計畫規定的樣本數就只描述，不做檢定
SHARES = (98, 100)          # 描述用：多久達到 C3 種子覆蓋數的 98% 和 100%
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


def changes(pairs: list[tuple[float, float]]) -> list[float]:
    """每一對的差。AUC 是除以秒數的小數，取到小數第 6 位，浮點誤差才不會拆開本來相等的差距。"""
    return [round(a - b, 6) for a, b in pairs]


def signed_ranks(pairs: list[tuple[float, float]]) -> list[int]:
    """依差距大小排名，再加上差的正負號。差為 0 的配對不提供方向，去掉。"""
    differences = [difference for difference in changes(pairs) if difference]
    ranks = doubled_ranks([abs(difference) for difference in differences])
    return [rank if difference > 0 else -rank for rank, difference in zip(ranks, differences, strict=True)]


def wilcoxon(pairs: list[tuple[float, float]]) -> float:
    """成對樣本的精確雙尾 p 值：列舉所有正負號。"""
    ranks = signed_ranks(pairs)
    distribution = Counter({0: 1})
    for rank in map(abs, ranks):
        distribution = distribution + Counter({total + rank: ways for total, ways in distribution.items()})
    return two_sided(distribution, sum(rank for rank in ranks if rank > 0))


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
    """A12 的 95% bootstrap 信賴區間。兩組各自重抽，所以用在成對資料時偏寬。"""
    draw = random.Random(seed)
    values = sorted(a12(draw.choices(a, k=len(a)), draw.choices(b, k=len(b))) for _ in range(rounds))
    return values[round(0.025 * rounds)], values[round(0.975 * rounds) - 1]


# ---------- 指標 ----------

def auc(points: list[tuple[int, int]], seconds: int) -> float:
    """整段時間的平均覆蓋數。兩個時間點之間維持前一個值。"""
    ends = [time for time, _ in points[1:]] + [seconds]
    return sum(value * (end - start) for (start, value), end in zip(points, ends, strict=True)) / seconds


def time_to(points: list[tuple[int, int]], goal: int, seconds: int) -> int:
    """第一次覆蓋到 goal 個 branch 的秒數。時間內沒有達到就記為 seconds + 1，排名一定最後。"""
    return next((time for time, value in points if value >= goal), seconds + 1)


def summary(values: list[float]) -> dict:
    low, _, high = quantiles(values, n=4, method="inclusive") if len(values) > 1 else (values[0],) * 3
    return {"n": len(values), "median": median(values), "q1": low, "q3": high, "values": values}


def within(by_config: dict[str, dict[int, list]], seconds: int) -> dict[str, dict[int, list]]:
    """只留下時間限制以內的點，配置和執行編號依序排列。"""
    return {config: {trial: [point for point in points if point[0] <= seconds]
                     for trial, points in sorted(trials.items())}
            for config, trials in sorted(by_config.items())}


def compare(by_config: dict[str, dict[int, float]]) -> list[dict]:
    """三組事先決定的比較。A12 大於 0.5 表示前者的 AUC 較高。

    better 是檢定指向的那一邊。成對檢定不能看 A12 決定方向，因為 A12 不管哪兩次是一對。
    """
    rows = []
    for first, second in COMPARISONS:
        a, b = by_config[first], by_config[second]
        values = list(a.values()), list(b.values())
        row = {"a": first, "b": second, "a12": a12(*values), "a12_ci": a12_interval(*values)}
        if (first, second) == ("C2", "C1"):
            # 同一個 trial 用同一組種子，只差字典，所以成對比較
            pairs = [(a[trial], b[trial]) for trial in sorted(a.keys() & b.keys())]
            lead = sum(signed_ranks(pairs))
            row |= {"test": "wilcoxon", "p": wilcoxon(pairs), "pairs": len(pairs),
                    "higher": sum(change > 0 for change in changes(pairs)), "median_change": median(changes(pairs))}
        else:
            lead = row["a12"] - 0.5
            row |= {"test": "mann-whitney", "p": mann_whitney(*values)}
        rows.append(row | {"better": first if lead > 0 else second if lead < 0 else None})
    for row, adjusted in zip(rows, holm([row["p"] for row in rows]), strict=True):
        row["p_holm"] = adjusted
    return rows


def shortage(by_config: dict[str, dict[int, float]]) -> str | None:
    """樣本數不足時回傳說明。兩個條件缺一個，這個目標的三個檢定就都不做。"""
    runs = min(len(by_config[config]) for config in ("C0", "C1", "C2"))
    pairs = len(by_config["C1"].keys() & by_config["C2"].keys())
    if runs >= MIN_RUNS and pairs >= MIN_PAIRS:
        return None
    return (f"每種配置 {runs} 次、C1 和 C2 配對 {pairs} 組，"
            f"少於分析計畫的最低要求（{MIN_RUNS} 次、{MIN_PAIRS} 組），所以只描述，不做檢定")


def load_curves(path: Path, kind: str = "branches") -> dict:
    """{目標: {配置: {trial: [(秒, 覆蓋數), ...]}}}"""
    curves: dict = defaultdict(lambda: defaultdict(lambda: defaultdict(list)))
    with path.open(newline="") as stream:
        for row in csv.DictReader(stream):
            points, second = curves[row["target"]][row["config"]][int(row["trial"])], int(row["t"])
            if points and second <= points[-1][0]:
                raise ValueError(f"{row['target']} {row['config']} 第 {row['trial']} 次的時間沒有遞增，資料可能重複")
            points.append((second, int(row[kind])))
    return curves


def analyse(curves: dict, limits: dict[str, int], lines: dict | None = None) -> dict:
    """limits 是 {目標: 每次執行的秒數}。主要指標是 AUC，只有它做檢定，其餘只描述。

    curves 是 branch 的曲線；給了 lines 就多列出最終的 line 覆蓋數。
    """
    report = {}
    for target, seconds in limits.items():
        if target not in curves:
            print(f"{target}：沒有完整的 block，略過", file=sys.stderr)
            continue
        # 最後一個 job 會超過時間限制，超過的長短每次不同，所以只採計時間內寫入的輸入
        inside = within(curves[target], seconds)
        expert = next(iter(inside["C3"].values()))[0][1]  # C3 種子本身的覆蓋數
        goals = {share: math.ceil(expert * share / 100) for share in SHARES}
        metrics = {"auc": lambda points, s=seconds: auc(points, s), "final": lambda points: points[-1][1],
                   **{f"time_to_{share}": lambda points, s=seconds, g=goal: time_to(points, g, s)
                      for share, goal in goals.items()}}
        values = {name: {config: {trial: metric(points) for trial, points in trials.items()}
                         for config, trials in inside.items()}
                  for name, metric in metrics.items()}
        if lines:
            values["final_lines"] = {config: {trial: points[-1][1] for trial, points in trials.items()}
                                     for config, trials in within(lines[target], seconds).items()}
        reason = shortage(values["auc"])
        report[target] = {
            "seconds": seconds, "goals": goals, "not_tested": reason,
            "metrics": {name: {config: summary(list(trials.values())) for config, trials in by_config.items()}
                        for name, by_config in values.items()},
            "tests": [] if reason else compare(values["auc"]),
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
    parser.add_argument("--schedule", type=Path, default=Path(__file__).with_name("campaign.json"))
    args = parser.parse_args()
    blocks = json.loads(args.schedule.read_text(encoding="utf-8"))["blocks"]
    limits = {run["target"]: block["seconds"] for block in blocks for run in block["slots"]}
    table = args.folder / "coverage.csv"
    report = analyse(load_curves(table), limits, load_curves(table, "lines"))
    (args.folder / "stats.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
