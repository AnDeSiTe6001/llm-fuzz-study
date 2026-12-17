#!/usr/bin/env python3
"""課堂展示：Fuzzgoat 的 crash 從發現、分群、最小化到迴歸測試。

在容器裡執行，不需要網路，約 1 分鐘。畫面文字用英文，和投影片一致。
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from label import HARNESS, SOURCE_ROOTS, check
from minimize import minimize

from triage import Target, list_files, summarize, triage_file

sys.path.insert(0, "/opt/experiment")
from run_slot import FLAGS, IGNORE_SIGPIPE, fuzzer_stats

BUILDS = Path("/fuzz/fuzzgoat")
SECONDS, JOBS = 20, 8
SEED = b"{}"  # 和 seeds/fuzzgoat/C0 相同


def step(number: int, title: str) -> None:
    print(f"\n\033[1m[{number}/4] {title}\033[0m")


def main() -> None:
    target = Target("fuzzgoat", BUILDS / "all_on" / HARNESS, SOURCE_ROOTS)
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        for part in ("corpus", "seeds", "crashes"):
            (folder / part).mkdir()
        seed = folder / "seeds/minimal"
        seed.write_bytes(SEED)
        result, _ = triage_file(target, seed)
        if result["bucket"]:
            raise SystemExit(f"The seed itself crashes: {result['key']}")

        step(1, f"Fuzz for {SECONDS} seconds, starting from one seed")
        with (folder / "fuzzer.log").open("wb") as log:
            subprocess.run([target.binary, *FLAGS, f"-max_total_time={SECONDS}", f"-artifact_prefix={folder}/crashes/",
                            folder / "corpus", folder / "seeds"], stdout=log, stderr=log, cwd=folder, **IGNORE_SIGPIPE)
        crashes = [path for path in list_files([folder / "crashes"]) if path.name.startswith("crash-")]
        print(f"{fuzzer_stats(folder / 'fuzzer.log').get('execs', 0):,} executions, {len(crashes)} crash files")

        step(2, "Triage: which of these are the same bug?")
        with ThreadPoolExecutor(JOBS) as pool:
            results = [{"path": path, **result} for path, (result, _) in
                       zip(crashes, pool.map(lambda path: triage_file(target, path), crashes), strict=True)]
        groups = summarize(results)
        for group in groups:
            _, error, access, *functions = group["key"].split("|")
            print(f"{group['files']:5} files  {error} {access:5}  in {' < '.join(filter(None, functions))}")

        step(3, "Minimise one crash without changing the bug")
        largest = max((row for row in results if row["bucket"] == groups[0]["bucket"]),
                      key=lambda row: row["path"].stat().st_size)
        data = largest["path"].read_bytes()
        smallest, _ = minimize(target, data, seconds=10)
        print(f"{len(data)} bytes: {data[:60]!r}{'…' if len(data) > 60 else ''}")
        print(f"{len(smallest)} bytes: {smallest!r}")

    step(4, "Regression test: 10 inputs with known causes")
    truth = json.loads(Path(__file__).with_name("ground_truth.json").read_text(encoding="utf-8"))
    if differences := check(BUILDS, truth, JOBS):
        raise SystemExit("\n".join(differences))
    print(f"All {len(truth['inputs'])} inputs still lead to the expected bug")


if __name__ == "__main__":
    began = time.monotonic()
    main()
    print(f"\nFinished in {time.monotonic() - began:.0f} seconds")
