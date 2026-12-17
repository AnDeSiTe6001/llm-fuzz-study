import itertools
import math
import random

import pytest
from stats import a12, a12_interval, analyse, auc, compare, doubled_ranks, holm, mann_whitney, time_to, wilcoxon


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


def test_a12_means_better_even_when_smaller_is_better():
    fast, slow = {n: float(n) for n in range(5)}, {n: float(n + 10) for n in range(5)}
    rows = compare({"C0": slow, "C1": fast, "C2": fast}, larger_is_better=False)
    assert [row["a12"] for row in rows] == [1, 1, 0.5]
    assert [row["test"] for row in rows] == ["mann-whitney", "mann-whitney", "wilcoxon"]


def test_whole_analysis():
    curves = {"cjson": {config: {trial: [(0, base + trial), (10, base + 20), (101, 999)] for trial in range(1, 11)}
                        for config, base in (("C0", 0), ("C1", 50), ("C2", 50), ("C3", 60))}}
    report = analyse(curves, {"cjson": {"seconds": 100, "threshold": 70}})["cjson"]
    assert report["primary"] == "time_to_threshold"
    assert report["metrics"]["time_to_threshold"]["C0"]["median"] == 101
    # 時間到之後才寫入的輸入（第 101 秒）不採計
    assert report["metrics"]["final"]["C0"]["median"] == 20
    assert report["tests"][0]["p"] == pytest.approx(2 / math.comb(20, 10))
    assert report["tests"][2]["p"] == 1
