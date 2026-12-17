#!/usr/bin/env python3
"""縮小 crash 檔，並保證縮小後的分群鍵不變。

1. libFuzzer 的 -minimize_crash=1 先快速縮小。它只比較堆疊頂端的函式名稱，不看錯誤類型，
   可能縮成另一個 bug，所以要重算分群鍵；變了就丟掉它的結果，從原始檔重來。
2. 自己的刪位元組迴圈收尾，每一步都確認分群鍵不變才接受。libFuzzer 一遇到不同的堆疊
   就停止，常常留下還能再刪的位元組。

用法：
  python3 triage/minimize.py --target fuzzgoat --source-root /src/fuzzgoat \\
      <fuzzer 執行檔> <crash 檔> <輸出檔>

預設只要求 bucket 不變。同一個 bucket 裡有好幾個 crash 位置時，加上 --key fine
才會留在原本的那一行。結果以 JSON 印到 stdout。
"""

import argparse
import json
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

from triage import Target, add_target_arguments, run_command, target_from, triage_file


def remove_bytes(data: bytes, is_same_bug: Callable[[bytes], bool], seconds: float) -> bytes:
    """反覆刪掉一段位元組，只接受 is_same_bug 為真的結果。

    段長從一半開始逐次減半，直到刪掉任何一個位元組都會改變結果，或時間用完。
    """
    deadline = time.monotonic() + seconds
    size = max(1, len(data) // 2)
    while data:
        removed = False
        start = 0
        while start < len(data):
            if time.monotonic() > deadline:
                return data
            candidate = data[:start] + data[start + size :]
            if is_same_bug(candidate):
                data = candidate
                removed = True
            else:
                start += size
        if size > 1:
            size //= 2
        elif not removed:
            break
    return data


def minimize_with_libfuzzer(target: Target, data: bytes, seconds: int) -> bytes | None:
    """用 libFuzzer 縮小；它沒有產生任何結果時回傳 None。"""
    with tempfile.TemporaryDirectory() as folder:
        # libFuzzer 用 shell 重新執行自己而且不加引號，所以檔案先複製到沒有空白的路徑。
        crash = Path(folder, "crash")
        smallest = Path(folder, "smallest")
        crash.write_bytes(data)
        command = [
            target.binary,
            "-minimize_crash=1",
            f"-max_total_time={seconds}",
            f"-timeout={target.timeout}",
            f"-rss_limit_mb={target.rss_limit_mb}",
            f"-exact_artifact_path={smallest}",
            crash,
        ]
        # -max_total_time 是每一輪的上限，每縮小一次就重新計時，所以另外設總時限。
        run_command(command, 2 * seconds, extra_asan="dedup_token_length=3")
        return smallest.read_bytes() if smallest.exists() else None


def minimize(target: Target, data: bytes, seconds: int, key: str = "bucket") -> tuple[bytes, dict]:
    """縮小一個 crash，回傳（縮小後的內容，過程摘要）。key 是必須保持不變的分群鍵。"""
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder, "input")

        def classify_bytes(content: bytes) -> dict:
            path.write_bytes(content)
            return triage_file(target, path)[0]

        original = classify_bytes(data)
        if original["bucket"] is None:
            raise ValueError("這個檔案沒有造成 crash，無法縮小")

        from_libfuzzer = minimize_with_libfuzzer(target, data, seconds)
        found = classify_bytes(from_libfuzzer) if from_libfuzzer is not None else None
        kept = found is not None and found[key] == original[key]
        smallest = remove_bytes(
            from_libfuzzer if kept else data,
            lambda content: classify_bytes(content)[key] == original[key],
            seconds,
        )
        final = classify_bytes(smallest)

    if final[key] != original[key]:
        raise RuntimeError("縮小後的分群鍵和原本不同，這個 crash 可能無法穩定重現")
    return smallest, {
        "original_size": len(data),
        "minimized_size": len(smallest),
        "libfuzzer": found and {"size": len(from_libfuzzer), "fine": found["fine"], "kept": kept},
        **final,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="縮小 crash 檔並確認分群鍵不變")
    add_target_arguments(parser)
    parser.add_argument("crash", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--seconds", type=int, default=60, help="兩個步驟各自的時間上限")
    parser.add_argument("--key", choices=("bucket", "fine"), default="bucket")
    args = parser.parse_args()

    smallest, summary = minimize(target_from(args), args.crash.read_bytes(), args.seconds, args.key)
    args.output.write_bytes(smallest)
    json.dump(summary, sys.stdout, ensure_ascii=False, indent=2)
    print()


if __name__ == "__main__":
    main()
