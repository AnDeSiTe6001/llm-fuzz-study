#!/usr/bin/env python3
"""檢查種子：在 ASan 建置上的執行時間、有沒有 crash，以及 parser 接不接受。在容器裡執行。

  check_seeds.py <目標> [asan ubsan]    加上 ubsan 就再用 UBSan 建置檢查一次，要用 run-ubsan 映像檔

從標準輸入讀一個 tar，把結果以 JSON 寫到標準輸出：
  {檔名: {"status": "ok" | "crash" | "timeout", "ms": 毫秒, "accepted": parser 是否完整接受}}
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from run_slot import HARNESS, IGNORE_SIGPIPE

FUZZ = Path("/fuzz")
EXECUTED = re.compile(rb"Executed .* in (\d+) ms")


def run(target: str, sanitizer: str, path: Path) -> tuple[str, int | None]:
    """執行一次，回傳（結果，毫秒）。libFuzzer 的逾時結束碼是 70，記憶體超量是 71。"""
    result = subprocess.run([FUZZ / target / sanitizer / HARNESS[target], "-timeout=10", "-rss_limit_mb=1536",
                             "-max_len=1048576", "-detect_leaks=0", path], capture_output=True, **IGNORE_SIGPIPE)
    found = EXECUTED.search(result.stderr)
    status = {0: "ok", 70: "timeout"}.get(result.returncode, "crash")
    if b"runtime error: " in result.stderr:  # UBSan 建置遇到錯誤會繼續執行，結束碼仍是 0
        status = "crash"
    return status, int(found[1]) if found else None


def execute(target: str, sanitizers: Sequence[str], path: Path) -> dict:
    """任何一種建置出錯就算出錯；時間以第一種建置為準。"""
    runs = [run(target, sanitizer, path) for sanitizer in sanitizers]
    return {"status": next((status for status, _ in runs if status != "ok"), "ok"), "ms": runs[0][1]}


def accepted(target: str, path: Path) -> bool:
    if target != "libarchive":
        output = subprocess.run([FUZZ / target / "plain" / f"{target}_check", path], capture_output=True).stdout
        return output.startswith(b"ok ")
    try:
        # 密碼和 harness 裡設定的相同
        return subprocess.run([FUZZ / "libarchive/plain/bsdtar", "--passphrase", "secret", "-xOf", path],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20,
                              env={**os.environ, "LC_ALL": "C.UTF-8"}).returncode == 0
    except subprocess.TimeoutExpired:
        return False


def main(target: str, *sanitizers: str) -> None:
    with tempfile.TemporaryDirectory() as folder:
        with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as archive:
            archive.extractall(folder, filter="data")
        paths = sorted(Path(folder).iterdir())
        with ThreadPoolExecutor(2) as pool:
            rows = pool.map(lambda path: {**execute(target, sanitizers or ["asan"], path),
                                          "accepted": accepted(target, path)}, paths)
            json.dump({path.name: row for path, row in zip(paths, rows, strict=True)}, sys.stdout)


if __name__ == "__main__":
    main(*sys.argv[1:])
