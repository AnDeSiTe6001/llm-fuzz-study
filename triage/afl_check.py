#!/usr/bin/env python3
"""用 AFL++ 再 fuzz 一次 Fuzzgoat，確認分類流程不依賴 libFuzzer。

分群鍵只取自 sanitizer 報告，照理和找到 crash 的 fuzzer 無關。這裡換一個引擎收集 crash，
再用同一套正確答案標記和評分；重播用的仍是主流程的 libFuzzer 版 harness。

在 run-afl 映像檔裡執行（make afl-check）：
  python3 triage/afl_check.py [--seconds 280] [--jobs 8]
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import tempfile
from pathlib import Path

from label import BUGS, label_files
from score import score_all

BUILDS = Path("/fuzz/fuzzgoat")
SEED = b"{}"  # 和 seeds/fuzzgoat/C0 相同
# 容器裡不能改 CPU 頻率和 core dump 的設定，而且檢查 crash 靠的是 ASan，不是 core dump
SETTINGS = {"AFL_NO_UI": "1", "AFL_NO_AFFINITY": "1", "AFL_SKIP_CPUFREQ": "1",
            "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES": "1"}


def fuzz(folder: Path, seconds: int, jobs: int) -> list[Path]:
    """同時跑 jobs 個互不相干的 afl-fuzz，回傳它們存下的 crash 檔。"""
    (folder / "seeds").mkdir()
    (folder / "seeds/minimal").write_bytes(SEED)
    # 映像檔預設的 ASAN_OPTIONS 等變數是給 libFuzzer 用的；拿掉之後，afl-fuzz 會用自己的設定
    env = {key: value for key, value in os.environ.items() if not key.endswith("SAN_OPTIONS")} | SETTINGS
    running = []
    for number in range(jobs):
        with (folder / f"{number}.log").open("wb") as log:
            running.append(subprocess.Popen(
                [BUILDS / "afl/afl-fuzz", "-i", folder / "seeds", "-o", folder / str(number), "-V", str(seconds),
                 "--", BUILDS / "afl/fuzzgoat_fuzzer"], stdout=log, stderr=log, env=env))
    for number, process in enumerate(running):
        if process.wait():
            raise SystemExit(f"afl-fuzz 失敗：\n{(folder / f'{number}.log').read_text(errors='replace')[-2000:]}")
    return sorted(folder.glob("*/default/crashes/id:*"))


def found_after(path: Path) -> float:
    """AFL++ 把找到的時間（毫秒）寫在檔名裡。"""
    return int(re.search(r",time:(\d+)", path.name)[1]) / 1000


def main() -> None:
    parser = argparse.ArgumentParser(description="用 AFL++ 確認分類流程不依賴 libFuzzer")
    parser.add_argument("--seconds", type=int, default=280, help="和 libFuzzer 那次相同")
    parser.add_argument("--jobs", type=int, default=8)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory() as name:
        files = fuzz(Path(name), args.seconds, args.jobs)
        records = label_files(BUILDS, files, args.jobs)
    print(f"AFL++ 跑 {args.jobs} 次、每次 {args.seconds} 秒，存下 {len(records)} 個 crash 檔")
    for bug in BUGS:
        times = {}
        for path, record in zip(files, records, strict=True):
            if record["label"] == bug:
                run = path.parents[2].name
                times[run] = min(times.get(run, float("inf")), found_after(path))
        count = sum(record["label"] == bug for record in records)
        first = f"，最早在第 {min(times.values()):.1f} 秒" if times else ""
        print(f"  {bug}：{count} 個檔案，{len(times)} / {args.jobs} 次執行找到{first}")
    print(f"  無法判定：{sum(record['label'] is None for record in records)} 個檔案")
    for scope, fields in score_all([record for record in records if record["label"]]).items():
        for field, result in fields.items():
            shown = {key: "—" if result[key] is None else f"{result[key]:.3f}" for key in ("precision", "recall")}
            print(f"{scope} {field}：{result['buckets']} 群，precision {shown['precision']}，recall {shown['recall']}，"
                  f"混在一起的群 {list(result['mixed_buckets'].values())}")


if __name__ == "__main__":
    main()
