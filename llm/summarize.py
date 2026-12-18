#!/usr/bin/env python3
"""統計種子產生的結果，寫到 results/seeds/summary.json，供說明文件和報告使用。

  summarize.py [similarity.py 的輸出]    省略時保留原本的相似度
"""
from __future__ import annotations

import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median

from claude_cli import cost
from generate import ROOT, RUNS, SEEDS, class_of, load_plan, wanted_classes

OUTPUT = ROOT / "results/seeds/summary.json"


def summarize_calls(folder: Path) -> dict:
    """每種呼叫的次數、退回次數、token 用量和成本。退回的呼叫也算成本。"""
    calls, prompts = defaultdict(list), defaultdict(set)
    for path in sorted(folder.glob("g[0-9][0-9]/*.json")):
        record, name = json.loads(path.read_text(encoding="utf-8")), path.stem.rsplit("-", 1)[0]
        calls[name].append(record)
        prompts[name].add(record["prompt_sha256"])
    if changed := [name for name, hashes in prompts.items() if len(hashes) > 1]:
        raise SystemExit(f"{folder.name}：{'、'.join(changed)} 的提示詞在各組之間不一致")
    return {name: {"calls": len(records), "rejected": sum("rejected" in record for record in records),
                   "output_tokens": sum(record["usage"]["output"] for record in records),
                   "thinking_tokens": sum(record["usage"]["thinking"] for record in records),
                   "usd": round(sum(cost(record["usage"]) for record in records), 2),
                   "median_seconds": median(record["seconds"] for record in records)}
            for name, records in calls.items()}


def summarize(plan: dict, target: str) -> dict:
    wanted = Counter()
    for families in plan["targets"][target]["calls"].values():
        wanted.update(wanted_classes(plan, families))
    kept, accepted, missing, sizes, dictionaries = Counter(), Counter(), [], [], []
    groups = sorted(path.parent for path in (SEEDS / target / "llm").glob("g[0-9][0-9]/manifest.csv"))
    for group in groups:
        with (group / "manifest.csv").open(encoding="utf-8", newline="") as stream:
            rows = list(csv.DictReader(stream))
        kept.update(row["class"] for row in rows)
        accepted.update(row["class"] for row in rows if row["accepted"] == "True")
        sizes += [int(row["bytes"]) for row in rows]
        missing += [f"{group.name} {kind}" for kind in wanted if kind not in {row["class"] for row in rows}]
        dictionaries.append(len((group / "dict.txt").read_text(encoding="utf-8").splitlines()))

    def by_partition(counts: Counter, times: int = 1) -> Counter:
        total = Counter()
        for kind, count in counts.items():
            total[class_of(kind).partition(".")[2]] += count * times
        return total

    asked, have, parsed = by_partition(wanted, len(groups)), by_partition(kept), by_partition(accepted)
    return {"groups": len(groups), "wanted": sum(wanted.values()) * len(groups), "kept": sum(kept.values()),
            "accepted": sum(accepted.values()), "missing_classes": missing,
            "partitions": {name: {"wanted": asked[name], "kept": have[name], "accepted": parsed[name]}
                           for name in plan["targets"][target]["partitions"]},
            "median_bytes": median(sizes), "dictionary_tokens": [min(dictionaries), median(dictionaries),
                                                                 max(dictionaries)],
            "calls": summarize_calls(RUNS / target)}


def main() -> None:
    plan = load_plan()
    report = {target: summarize(plan, target) for target in plan["targets"]
              if any((SEEDS / target / "llm").glob("g[0-9][0-9]/manifest.csv"))}
    if len(sys.argv) > 1:
        similarity = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    else:
        before = json.loads(OUTPUT.read_text(encoding="utf-8"))
        similarity = {target: data["similarity"] for target, data in before.items() if "similarity" in data}
    for target, found in similarity.items():
        report[target]["similarity"] = found
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(report, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
