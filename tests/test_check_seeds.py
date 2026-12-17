"""種子檢查：哪些執行結果算出錯。"""
import subprocess
from pathlib import Path

import check_seeds
import pytest


@pytest.mark.parametrize(("code", "output", "status"), [
    (0, b"Executed seed in 3 ms", "ok"),
    (70, b"ALARM: working on the last Unit for 11 seconds", "timeout"),
    (71, b"SUMMARY: libFuzzer: out-of-memory", "crash"),
    (0, b"confuse.c:1:2: runtime error: signed integer overflow\nExecuted seed in 3 ms", "crash"),
])
def test_a_problem_in_any_build_counts(monkeypatch, code, output, status):
    """UBSan 建置遇到錯誤會繼續執行，結束碼仍是 0，所以要看輸出。"""
    def run(command, **_):
        if "ubsan" in command[0].parts:
            return subprocess.CompletedProcess(command, code, stderr=output)
        return subprocess.CompletedProcess(command, 0, stderr=b"Executed seed in 5 ms")

    monkeypatch.setattr(subprocess, "run", run)
    assert check_seeds.execute("libconfuse", ["asan", "ubsan"], Path("seed")) == {"status": status, "ms": 5}
