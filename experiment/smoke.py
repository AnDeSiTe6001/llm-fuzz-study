#!/usr/bin/env python3
"""用很小的規模走完整個流程：fuzzing、污染檢查、覆蓋率重播、統計、HTML。

每個目標一個 block，四種配置各 2 次。結果寫到 out/<名稱>/，只用來確認流程能動，數字沒有意義。
"""
from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
import time
from pathlib import Path

import campaign
import stats
from schedule import make_blocks

TARGETS = ("libarchive", "cjson")


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--seconds", type=int, default=180)
    parser.add_argument("--image", default="llm-fuzz:dev")
    args = parser.parse_args()

    name = time.strftime("smoke-%m%d-%H%M%S")
    out: Path = campaign.ROOT / "out" / name
    out.mkdir(parents=True)
    blocks = [block for target in TARGETS for block in make_blocks(target, range(1, 3), args.seconds)]
    (out / "schedule.json").write_text(json.dumps({"blocks": blocks}), encoding="utf-8")
    try:
        campaign.start(name, out / "schedule.json", args.image)
        campaign.inspect(name, args.image, "wait")
    finally:
        campaign.stop(name)
    campaign.inspect(name, args.image, "check")
    campaign.measure(name, out, args.image, jobs=8)
    table = out / "coverage.csv"
    report = stats.analyse(stats.load_curves(table), dict.fromkeys(TARGETS, args.seconds),
                           stats.load_curves(table, "lines"))
    (out / "stats.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    subprocess.run([sys.executable, campaign.ROOT / "tools/build_doc.py", "--results", out,
                    "--out", out / "index.html"], check=True)

    with (out / "trials.csv").open(newline="") as stream:
        ran = sum(1 for _ in csv.DictReader(stream))
    expected = sum(len(block["slots"]) for block in blocks)
    for target, result in report.items():
        print(target, {config: row["median"] for config, row in result["metrics"]["final"].items()})
    print(f"完成 {ran} / {expected} 次執行，結果在 {out / 'index.html'}")
    return 0 if ran == expected else 1


if __name__ == "__main__":
    sys.exit(main())
