#!/usr/bin/env python3
"""檢查種子：在 ASan 建置上的執行時間、有沒有 crash，以及 parser 接不接受。在容器裡執行。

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
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from run_slot import HARNESS, IGNORE_SIGPIPE

FUZZ = Path("/fuzz")
EXECUTED = re.compile(rb"Executed .* in (\d+) ms")


def execute(target: str, path: Path) -> dict:
    """libFuzzer 的逾時結束碼是 70，記憶體超量是 71。"""
    result = subprocess.run([FUZZ / target / "asan" / HARNESS[target], "-timeout=10", "-rss_limit_mb=1536",
                             "-max_len=1048576", "-detect_leaks=0", path], capture_output=True, **IGNORE_SIGPIPE)
    found = EXECUTED.search(result.stderr)
    status = {0: "ok", 70: "timeout"}.get(result.returncode, "crash")
    return {"status": status, "ms": int(found[1]) if found else None}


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


def main(target: str) -> None:
    with tempfile.TemporaryDirectory() as folder:
        with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as archive:
            archive.extractall(folder, filter="data")
        paths = sorted(Path(folder).iterdir())
        with ThreadPoolExecutor(2) as pool:
            rows = pool.map(lambda path: {**execute(target, path), "accepted": accepted(target, path)}, paths)
            json.dump({path.name: row for path, row in zip(paths, rows, strict=True)}, sys.stdout)


if __name__ == "__main__":
    main(sys.argv[1])
