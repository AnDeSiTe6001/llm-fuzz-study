#!/usr/bin/env python3
"""產生 block 排程，寫到標準輸出。

  schedule.py libarchive:7200 cjson:1800                         主實驗：每種配置 10 次
  schedule.py libarchive:180 cjson:180 --trials 2                小規模試跑
  schedule.py libconfuse:10800 --trials 8 --configs C0 C2        Stage C
"""
from __future__ import annotations

import argparse
import json
import random
import sys

CONFIGS = ("C0", "C1", "C2", "C3")
SLOTS = 8  # 同時執行的容器數


def make_blocks(target: str, trials: range, seconds: int, configs: tuple = CONFIGS, seed: int = 2026) -> list[dict]:
    """每個 block 的 slot 平均分給各種配置。配置在 slot 上的位置隨機，避免某種配置固定佔用同一個容器。"""
    per_block = SLOTS // len(configs)
    if len(trials) % per_block:
        raise ValueError("執行次數必須是每個 block 次數的倍數")
    shuffler = random.Random(f"{target}-{seed}")
    blocks = []
    for number, first in enumerate(trials[::per_block], start=1):
        slots = [{"target": target, "config": config, "trial": trial}
                 for config in configs for trial in range(first, first + per_block)]
        shuffler.shuffle(slots)
        blocks.append({"id": f"{target}-{number}", "seconds": seconds, "slots": slots})
    return blocks


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("target", nargs="+", help="<目標>:<每次執行的秒數>，依執行順序排列")
    parser.add_argument("--trials", type=int, default=10)
    parser.add_argument("--configs", nargs="+", choices=CONFIGS, default=CONFIGS)
    args = parser.parse_args()
    blocks = []
    for item in args.target:
        name, seconds = item.split(":")
        blocks += make_blocks(name, range(1, args.trials + 1), int(seconds), tuple(args.configs))
    # 一個 slot 一行，方便看出排程的差異
    rows = ",\n".join(f' {{"id": "{block["id"]}", "seconds": {block["seconds"]}, "slots": [\n  '
                      + ",\n  ".join(json.dumps(slot) for slot in block["slots"]) + "]}" for block in blocks)
    sys.stdout.write(f'{{"blocks": [\n{rows}\n]}}\n')


if __name__ == "__main__":
    main()
