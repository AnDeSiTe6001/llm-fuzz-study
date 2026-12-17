#!/usr/bin/env python3
"""查看一組實驗。在容器裡執行，由 campaign.py 呼叫。

  status.py ready <資料夾>   確認排程用到的種子和字典都已經安裝
  status.py show <資料夾>    列出每個 block 和 slot 的狀態
  status.py wait <資料夾>    等到全部做完；有 block 被跳過就失敗
  status.py check <資料夾>   確認每種配置只用了自己該有的種子和字典
"""
from __future__ import annotations

import re
import sys
import time
from pathlib import Path

from run_slot import MAX_ATTEMPTS, fuzzer_stats, latest_attempt, read_json, seed_folder


def finished_trials(campaign: Path) -> list[Path]:
    """只取完整 block 的最後一次嘗試。"""
    folders = []
    for block in read_json(campaign / "schedule.json")["blocks"]:
        attempt = latest_attempt(campaign / block["id"], len(block["slots"]))
        if attempt.all("done"):
            folders += [attempt.slot(slot) for slot in attempt.slots]
    return folders


def ready(campaign: Path, seeds: Path = Path("/seeds")) -> bool:
    needed = set()
    for block in read_json(campaign / "schedule.json")["blocks"]:
        for run in block["slots"]:
            folder = seed_folder(seeds, run)
            needed.add(folder)
            if run["config"] == "C2":
                needed.add(folder.parent / "dict.txt")
    missing = sorted(path for path in needed if not path.exists())
    print("".join(f"缺少 {path}\n" for path in missing), end="")
    return not missing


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


def show(campaign: Path) -> bool:
    done = 0
    blocks = read_json(campaign / "schedule.json")["blocks"]
    for block in blocks:
        attempt = latest_attempt(campaign / block["id"], len(block["slots"]))
        if attempt.all("done"):
            done += 1
            print(f"{block['id']}：完成（第 {attempt.number} 次嘗試）")
        elif attempt.number == MAX_ATTEMPTS and attempt.any("failed"):
            print(f"{block['id']}：失敗 {MAX_ATTEMPTS} 次，已跳過")
        elif attempt.folder.exists():
            print(f"{block['id']}：第 {attempt.number} 次嘗試")
            for slot, run in enumerate(block["slots"]):
                print(f"  slot {slot}  {run['config']} #{run['trial']:<2}  {describe(attempt.slot(slot))}")
        else:
            print(f"{block['id']}：未開始")
    print(f"完成 {done} / {len(blocks)} 個 block")
    return done == len(blocks)


def wait(campaign: Path) -> bool:
    slots = len(read_json(campaign / "schedule.json")["blocks"][0]["slots"])
    while sum(1 for _ in campaign.glob("finished-*.json")) < slots:
        time.sleep(2)
    return show(campaign)


def check(campaign: Path) -> bool:
    """字典只能出現在 C2；同一組種子的內容必須相同，不同組必須不同。"""
    problems, digests = [], {}
    trials = finished_trials(campaign)
    for folder in trials:
        run = read_json(folder / "started.json")
        label = f"{run['target']} {run['config']} #{run['trial']}"
        log = (folder / "fuzzer.log").read_bytes()
        loaded = re.search(rb"Dictionary: (\d+) entries", log)
        if bool(loaded) != (run["config"] == "C2") or any("-dict=" in a for a in run["command"]) != bool(loaded):
            problems.append(f"{label}：字典的載入情況不對")
        source = {"C0": "C0", "C3": "C3"}.get(run["config"], f"g{run['trial']:02d}")
        digests.setdefault(run["target"], {}).setdefault(source, set()).add(run["seed_sha256"])
    for target, sources in digests.items():
        problems += [f"{target} {source}：每次執行的種子不一致" for source, found in sources.items() if len(found) > 1]
        if len(set().union(*sources.values())) < len(sources):
            problems.append(f"{target}：不同配置用了內容相同的種子")
    expert = [str(path) for pattern in ("*.dict", "*.options", "*corpus*.zip") for path in Path("/fuzz").rglob(pattern)]
    problems += [f"映像檔含有專家的種子或字典：{path}" for path in expert]
    print("\n".join(problems) or f"{len(trials)} 次執行的種子和字典都正確")
    return bool(trials) and not problems


if __name__ == "__main__":
    action = {"ready": ready, "show": show, "wait": wait, "check": check}[sys.argv[1]]
    passed = action(Path(sys.argv[2]))
    sys.exit(0 if passed or action is show else 1)
