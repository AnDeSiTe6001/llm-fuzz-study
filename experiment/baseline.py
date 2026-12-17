#!/usr/bin/env python3
"""開跑之前量測每組種子本身的覆蓋率，並依分析計畫的規則決定 cJSON 的門檻。在容器裡執行。

  baseline.py <排程.json> <輸出資料夾>

輸出 coverage.json（每組種子的覆蓋數）和 analysis.json（stats.py 的設定）。
這一步只看種子，不看任何執行結果，所以門檻在開跑前就固定了。
"""
from __future__ import annotations

import argparse
import math
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from measure import Replayer, covered
from run_slot import read_json, seed_folder, write_json

SHARES = (95, 98, 99)      # 門檻的候選：C3 種子覆蓋數的百分比
MAX_AT_START = 2           # 最多幾組 LLM 種子可以一開始就達到


def choose_threshold(reference: int, groups: list[int]) -> tuple[int, int]:
    """回傳（百分比，branch 數）：符合規則的最低候選；都不符合就用最高的。"""
    for share in SHARES:
        threshold = math.ceil(reference * share / 100)
        if sum(value >= threshold for value in groups) <= MAX_AT_START:
            break
    return share, threshold


def measure(target: str, folder: Path, fuzz: Path, work: Path) -> dict:
    replayer = Replayer(target, fuzz, Path(tempfile.mkdtemp(dir=work)))
    files = sorted(folder.iterdir())
    replayer.add(files)
    return {"files": len(files), "lost": len(replayer.lost), **covered(replayer.by_file())}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("schedule", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--jobs", type=int, default=8)
    parser.add_argument("--fuzz", type=Path, default=Path("/fuzz"))
    parser.add_argument("--seeds", type=Path, default=Path("/seeds"))
    args = parser.parse_args()
    runs = [(slot, block["seconds"]) for block in read_json(args.schedule)["blocks"] for slot in block["slots"]]
    seconds = {slot["target"]: limit for slot, limit in runs}
    folders = {target: {} for target in seconds}
    for slot, _ in runs:
        name = slot["config"] if slot["config"] in ("C0", "C3") else f"g{slot['trial']:02d}"
        folders[slot["target"]][name] = seed_folder(args.seeds, slot)
    # 少了幾組種子，「最多 2 組」的規則會選出太低的門檻
    if missing := [str(folder) for found in folders.values() for folder in found.values() if not folder.is_dir()]:
        sys.exit("種子還沒有全部安裝：" + "、".join(sorted(missing)))
    coverage, analysis = {}, {}
    with tempfile.TemporaryDirectory() as work, ThreadPoolExecutor(args.jobs) as pool:
        jobs = {target: {name: pool.submit(measure, target, folder, args.fuzz, Path(work))
                         for name, folder in sorted(found.items())} for target, found in folders.items()}
        for target, found in jobs.items():
            coverage[target] = {name: job.result() for name, job in found.items()}
            analysis[target] = {"seconds": seconds[target], "threshold": None}
    groups = [row["branches"] for name, row in coverage["cjson"].items() if name.startswith("g")]
    share, threshold = choose_threshold(coverage["cjson"]["C3"]["branches"], groups)
    analysis["cjson"]["threshold"] = threshold
    reached = sum(value >= threshold for value in groups)
    print(f"cJSON 門檻：C3 種子的 {share}%，{threshold} 個 branch；{reached} / {len(groups)} 組一開始就達到")
    write_json(args.out / "coverage.json", coverage)
    write_json(args.out / "analysis.json", analysis)


if __name__ == "__main__":
    main()
