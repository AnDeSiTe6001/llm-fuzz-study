#!/usr/bin/env python3
"""用正確答案替分群評分：pairwise precision / recall，以及每個 bug 被分成幾群。

把 crash 兩兩配對來看：
  precision：被放進同一群的配對裡，有多少真的是同一個 bug（低代表把不同 bug 混在一起）。
  recall：   同一個 bug 的配對裡，有多少被放進同一群（低代表一個 bug 被拆成很多群）。

用法：
  python3 triage/score.py [--per-site 20] <triage/label.py 的輸出，或 triage/ground_truth.json>
"""

import argparse
import json
from collections import Counter, defaultdict
from math import comb
from pathlib import Path

from label import PLANTED


def pairwise(labels: list[str], buckets: list[str]) -> dict:
    """計算 precision 和 recall；沒有任何配對可算時是 None，不當成 0 或 1。"""

    def pairs(values) -> int:
        return sum(comb(count, 2) for count in Counter(values).values())

    both = pairs(zip(labels, buckets, strict=True))
    same_bucket = pairs(buckets)
    same_label = pairs(labels)
    return {
        "precision": both / same_bucket if same_bucket else None,
        "recall": both / same_label if same_label else None,
        "correct_pairs": both,
        "same_bucket_pairs": same_bucket,
        "same_bug_pairs": same_label,
    }


def score(records: list[dict], field: str) -> dict:
    """替一種分群鍵（bucket 或 fine）評分。"""
    labels = [record["label"] for record in records]
    buckets = [record[field] for record in records]
    buckets_of_bug = defaultdict(set)
    bugs_of_bucket = defaultdict(set)
    for label, bucket in zip(labels, buckets, strict=True):
        buckets_of_bug[label].add(bucket)
        bugs_of_bucket[bucket].add(label)
    return {
        "crashes": len(records),
        "bugs": len(buckets_of_bug),
        "buckets": len(bugs_of_bucket),
        **pairwise(labels, buckets),
        "buckets_per_bug": {bug: len(found) for bug, found in sorted(buckets_of_bug.items())},
        "mixed_buckets": {b: sorted(bugs) for b, bugs in bugs_of_bucket.items() if len(bugs) > 1},
    }


def limit_per_site(records: list[dict], limit: int) -> list[dict]:
    """每個 crash 位置只留前 limit 筆，避免最常出現的位置主導分數。

    libFuzzer 用內容的 SHA-1 命名 crash 檔，所以依檔名排序的前幾筆等於隨機抽樣。
    """
    kept, seen = [], Counter()
    for record in records:
        seen[record["fine"]] += 1
        if seen[record["fine"]] <= limit:
            kept.append(record)
    return kept


def score_all(records: list[dict]) -> dict:
    """植入的 bug 和全部的 bug 分開算，兩種分群鍵各算一次。"""
    planted = [record for record in records if record["label"] in PLANTED]
    return {
        scope: {field: score(subset, field) for field in ("bucket", "fine")}
        for scope, subset in (("planted", planted), ("all", records))
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="用正確答案替分群評分")
    parser.add_argument("labels", type=Path)
    parser.add_argument("--per-site", type=int, help="每個 crash 位置最多取幾個檔案")
    args = parser.parse_args()

    document = json.loads(args.labels.read_text(encoding="utf-8"))
    records = document.get("files") or document["inputs"]
    decided = [record for record in records if record["label"]]
    if args.per_site:
        decided = limit_per_site(decided, args.per_site)
    result = {"undecided": sum(not record["label"] for record in records), **score_all(decided)}
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
