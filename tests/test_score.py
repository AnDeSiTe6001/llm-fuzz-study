"""評分與標記規則的測試，不需要 Docker。"""

import hashlib
import json
from pathlib import Path

import pytest
from label import BUILDS, decide
from score import limit_per_site, pairwise, score_all

from triage import Report

GROUND_TRUTH = json.loads(
    (Path(__file__).resolve().parents[1] / "triage/ground_truth.json").read_text(encoding="utf-8")
)
INPUTS = GROUND_TRUTH["inputs"]


def test_perfect_grouping():
    result = pairwise(["a", "a", "b", "b"], ["x", "x", "y", "y"])
    assert (result["precision"], result["recall"]) == (1, 1)


def test_one_bug_split_into_two_buckets_lowers_recall_only():
    # 同一個 bug 的 4 個 crash 有 6 對，分成兩群後只剩 2 對在一起。
    result = pairwise(["a"] * 4, ["x", "x", "y", "y"])
    assert result["precision"] == 1
    assert result["recall"] == pytest.approx(2 / 6)


def test_two_bugs_in_one_bucket_lower_precision_only():
    result = pairwise(["a", "a", "b", "b"], ["x"] * 4)
    assert result["precision"] == pytest.approx(2 / 6)
    assert result["recall"] == 1


def test_score_is_none_without_any_pair():
    result = pairwise(["a", "b"], ["x", "y"])
    assert result["precision"] is None
    assert result["recall"] is None


def test_ten_crash_sites_with_twenty_files_each():
    """每個位置 20 個檔案時的預期分數，事先由預測的 crash 位置算出。"""
    records = [entry for entry in INPUTS for _ in range(20)]
    scores = score_all(records)

    def rounded(scope, field):
        result = scores[scope][field]
        return result["buckets"], round(result["precision"], 2), round(result["recall"], 2)

    assert rounded("planted", "bucket") == (5, 1.00, 0.70)
    assert rounded("all", "bucket") == (6, 0.59, 0.90)
    assert rounded("all", "fine") == (10, 1.00, 0.49)


def test_buckets_per_bug():
    result = score_all(INPUTS)["all"]["bucket"]
    assert result["buckets_per_bug"]["object_over_read"] == 2
    assert list(result["mixed_buckets"].values()) == [["escape_over_read", "literal_over_read"]]


def test_limit_per_site():
    records = [{"number": i, "fine": "x" if i < 5 else "y"} for i in range(7)]
    assert [record["number"] for record in limit_per_site(records, 2)] == [0, 1, 5, 6]


CRASH = Report("heap-buffer-overflow", "READ")
OTHER_CRASH = Report("bad-free")


def reports(**changed):
    return {build: changed.get(build, CRASH) for build in BUILDS}


@pytest.mark.parametrize(
    ("observed", "label"),
    [
        (reports(no_null_read=None, no_planted=None), "null_read"),
        # 第一份報告換成另一個 bug 也算改變：它原本被蓋住。
        (reports(no_object_over_read=OTHER_CRASH, no_planted=None), "object_over_read"),
        (reports(no_literal_over_read=None), "literal_over_read"),
    ],
)
def test_label_is_the_switch_that_changes_the_first_report(observed, label):
    assert decide(observed) == label


@pytest.mark.parametrize(
    "observed",
    [
        reports(),
        reports(all_on=None, no_null_read=None, no_planted=None),
        reports(no_null_read=None, no_invalid_free=None, no_planted=None),
        reports(no_null_read=None),
        reports(no_literal_over_read=None, no_planted=None),
    ],
    ids=["都沒變", "沒有 crash", "兩個都有影響", "和 no_planted 矛盾", "原有的 bug 不該受影響"],
)
def test_label_is_undecided(observed):
    assert decide(observed) is None


def test_ground_truth_is_consistent():
    assert len(INPUTS) == 10
    assert {entry["label"] for entry in INPUTS} == set(GROUND_TRUTH["bugs"])
    for entry in INPUTS:
        bucket = hashlib.sha1(entry["key"].encode()).hexdigest()[:12]
        assert entry["bucket"] == bucket
        assert entry["fine"] == f"{bucket}@{entry['location']}"
