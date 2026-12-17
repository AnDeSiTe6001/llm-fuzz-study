import itertools
import math
import random

import pytest
from stats import (
    a12,
    a12_interval,
    analyse,
    auc,
    compare,
    doubled_ranks,
    holm,
    load_curves,
    mann_whitney,
    time_to,
    wilcoxon,
)


@pytest.mark.parametrize("size", [3, 4, 5, 10])
def test_complete_separation_gives_the_smallest_possible_p(size):
    low, high = list(range(size)), list(range(100, 100 + size))
    assert mann_whitney(low, high) == pytest.approx(2 / math.comb(2 * size, size))


def test_identical_groups_are_not_different():
    assert mann_whitney([5] * 10, [5] * 10) == 1
    assert wilcoxon([(3, 3)] * 10) == 1


def brute_force(a, b):
    pooled = [*a, *b]
    ranks = doubled_ranks(pooled)
    center = len(a) * (len(pooled) + 1)
    observed = abs(sum(ranks[:len(a)]) - center)
    sums = [sum(choice) for choice in itertools.combinations(ranks, len(a))]
    return sum(abs(total - center) >= observed for total in sums) / len(sums)


def test_ties_match_enumeration():
    draw = random.Random(1)
    for _ in range(20):
        a, b = ([draw.randrange(6) for _ in range(size)] for size in (5, 6))
        assert mann_whitney(a, b) == pytest.approx(brute_force(a, b))


@pytest.mark.parametrize(("pairs", "expected"), [(10, 2 / 1024), (7, 2 / 128)])
def test_paired_test_with_every_difference_in_one_direction(pairs, expected):
    assert wilcoxon([(n + 1.5, 0) for n in range(pairs)]) == pytest.approx(expected)


def test_paired_test_known_value():
    # 差為 1、2、-3、4、5：正的名次和 12，離平均 7.5 至少一樣遠的有 10 種（共 32 種）
    assert wilcoxon([(1, 0), (2, 0), (0, 3), (4, 0), (5, 0)]) == pytest.approx(10 / 32)


def test_equal_differences_stay_tied_despite_rounding_errors():
    # AUC 是除以秒數的小數，直接相減時，本來相等的差距會有極小的誤差
    c1 = [848574, 859506, 854413, 856809, 865035, 849695, 853665, 867086, 860936, 855000]
    change = [-8254, 8803, 8803, 8803, -8803, -8803, -6939, 8803, -8803, 6939]
    exact = wilcoxon([(value, 0) for value in change])
    pairs = [((value + more) / 1800, value / 1800) for value, more in zip(c1, change, strict=True)]
    assert wilcoxon(pairs) == pytest.approx(exact) == pytest.approx(0.9316, abs=1e-4)


def test_holm():
    assert holm([0.01, 0.04, 0.03]) == pytest.approx([0.03, 0.06, 0.06])
    assert holm([0.5, 0.9, 0.6]) == pytest.approx([1, 1, 1])


def test_effect_size():
    assert a12([2, 3], [0, 1]) == 1
    assert a12([1, 2], [1, 2]) == 0.5
    low, high = a12_interval([2, 3, 4, 5], [1, 2, 3, 4], rounds=500)
    assert 0 <= low < a12([2, 3, 4, 5], [1, 2, 3, 4]) < high <= 1


def test_curve_metrics():
    points = [(0, 10), (50, 20), (100, 30)]
    assert auc(points, 100) == 15
    assert auc(points, 200) == 22.5
    assert [time_to(points, value, 100) for value in (10, 20, 30, 31)] == [0, 50, 100, 101]


def test_planned_comparisons():
    low, high = {n: float(n) for n in range(5)}, {n: float(n + 10) for n in range(5)}
    rows = compare({"C0": low, "C1": high, "C2": high})
    assert [row["a12"] for row in rows] == [1, 1, 0.5]
    assert [row["test"] for row in rows] == ["mann-whitney", "mann-whitney", "wilcoxon"]


def test_paired_result_names_the_side_that_wins_within_pairs():
    # C2 在 7 組裡各高 1，在數值很接近的 3 組裡各低 0.5。A12 不看配對，反而略低於 0.5
    c1 = [1.0, 1.1, 1.2, *range(100, 800, 100)]
    c2 = [value - 0.5 if value < 2 else value + 1 for value in c1]
    rows = compare({config: dict(enumerate(values)) for config, values in
                    (("C0", [0.0] * 10), ("C1", c1), ("C2", c2))})
    paired = rows[2]
    assert paired["a12"] < 0.5 and paired["p_holm"] < 0.05
    assert paired["better"] == "C2"
    assert (paired["pairs"], paired["higher"], paired["median_change"]) == (10, 7, 1)
    assert [row["better"] for row in rows[:2]] == ["C1", "C2"]


def make_curves(trials):
    return {"cjson": {config: {trial: [(0, base + trial), (10, base + 20), (101, 999)] for trial in trials}
                      for config, base in (("C0", 0), ("C1", 50), ("C2", 50), ("C3", 60))}}


LIMITS = {"cjson": 100}


def test_whole_analysis():
    curves = make_curves(range(1, 11))
    report = analyse(curves, LIMITS, curves)["cjson"]
    assert report["metrics"]["auc"]["C0"]["median"] == pytest.approx(18.55)
    # C3 種子覆蓋 61 個：C1 在第 10 秒超過，C0 一直沒有達到
    assert report["goals"] == {98: 60, 100: 61}
    assert [report["metrics"]["time_to_100"][config]["median"] for config in ("C0", "C1")] == [101, 10]
    # 時間到之後才寫入的輸入（第 101 秒）不採計
    assert report["metrics"]["final"]["C0"]["median"] == report["metrics"]["final_lines"]["C0"]["median"] == 20
    assert report["tests"][0]["p"] == pytest.approx(2 / math.comb(20, 10))
    assert report["tests"][2]["p"] == 1 and report["tests"][2]["better"] is None


@pytest.mark.parametrize(("trials", "tested"), [(6, False), (7, True)])
def test_too_few_runs_are_described_but_not_tested(trials, tested):
    report = analyse(make_curves(range(1, trials + 1)), LIMITS)["cjson"]
    assert bool(report["tests"]) == tested and bool(report["not_tested"]) != tested
    assert report["metrics"]["final"]["C0"]["n"] == trials


def test_target_without_a_finished_block_is_skipped():
    assert list(analyse(make_curves(range(1, 11)), {"libarchive": 1, **LIMITS})) == ["cjson"]


def test_duplicated_rows_are_an_error(tmp_path):
    rows = ["target,config,trial,t,branches", "cjson,C0,1,0,5", "cjson,C0,1,3,6"]
    (tmp_path / "coverage.csv").write_text("\n".join([*rows, *rows[1:]]))
    with pytest.raises(ValueError, match="重複"):
        load_curves(tmp_path / "coverage.csv")
