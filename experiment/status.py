#!/usr/bin/env python3
"""列出每個 block 和 slot 的狀態。在容器裡執行，由 campaign.py status 呼叫。"""
from __future__ import annotations

import sys
import time
from pathlib import Path

from run_slot import fuzzer_stats, latest_attempt, read_json


def describe(folder: Path) -> str:
    for state in ("failed", "done", "started", "ready"):
        if (folder / f"{state}.json").exists():
            data = read_json(folder / f"{state}.json")
            break
    else:
        return "尚未加入"
    if state == "failed":
        return f"作廢：{data['reason']}"
    if state == "ready":
        return "等待其他 slot"
    stats = fuzzer_stats(folder / "fuzzer.log")
    elapsed = data["elapsed"] if state == "done" else time.time() - data["time"]
    return (f"{'完成' if state == 'done' else '執行中'} {elapsed / 60:6.1f} 分  cov {stats.get('cov', 0):6}  "
            f"執行 {stats.get('execs', 0):>11,} 次  crash/timeout/oom "
            f"{stats.get('crashes', 0)}/{stats.get('timeouts', 0)}/{stats.get('ooms', 0)}")


def main(campaign: Path) -> None:
    done = 0
    blocks = read_json(campaign / "schedule.json")["blocks"]
    for block in blocks:
        attempt = latest_attempt(campaign / block["id"], len(block["slots"]))
        if attempt.all("done"):
            done += 1
            print(f"{block['id']}：完成（第 {attempt.number} 次嘗試）")
        elif attempt.folder.exists():
            print(f"{block['id']}：第 {attempt.number} 次嘗試")
            for slot, run in enumerate(block["slots"]):
                print(f"  slot {slot}  {run['config']} #{run['trial']:<2}  {describe(attempt.slot(slot))}")
        else:
            print(f"{block['id']}：未開始")
    print(f"完成 {done} / {len(blocks)} 個 block")
    for path in campaign.glob("stuck-*.json"):
        print(f"{path.stem}：重試太多次，已停止")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
