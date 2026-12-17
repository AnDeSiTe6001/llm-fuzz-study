#!/usr/bin/env python3
"""檢查 LLM 種子是不是背出 OSS-Fuzz 公開語料庫的內容。在容器裡執行。

  similarity.py <LLM 種子的資料夾> <C3 的資料夾> <輸出 JSON>

兩個指標：內容完全相同，以及 byte 5-gram 集合的 Jaccard 相似度。每個種子只記錄最像的那個檔案。
cJSON 的 4 個旗標和結尾 NUL 是實驗程式加上去的，比對前先去掉。
"""
from __future__ import annotations

import hashlib
import json
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

GRAM = 5
SHORT = 32       # 更短的檔案本來就容易相同，例如 "{}"，分開統計
SIMILAR = 0.8
CHUNK = 400


def content(path: Path, target: str) -> bytes:
    data = path.read_bytes()
    return data[4:-1] if target == "cjson" else data


def grams(data: bytes) -> set[bytes]:
    return {data[i:i + GRAM] for i in range(len(data) - GRAM + 1)}


class Index:
    """由 5-gram 反查哪些種子含有它。"""

    def __init__(self, seeds: dict[str, bytes]):
        self.sizes, self.owners, self.digests = {}, defaultdict(list), defaultdict(list)
        for name, data in seeds.items():
            found = grams(data)
            self.sizes[name] = len(found)
            self.digests[hashlib.sha256(data).digest()].append(name)
            for gram in found:
                self.owners[gram].append(name)

    def compare(self, data: bytes) -> tuple[dict[str, float], list[str]]:
        """回傳（每個種子和這個檔案的相似度，內容完全相同的種子）。"""
        found, shared = grams(data), Counter()
        for gram in found & self.owners.keys():
            shared.update(self.owners[gram])
        scores = {name: both / (self.sizes[name] + len(found) - both) for name, both in shared.items()}
        return scores, self.digests.get(hashlib.sha256(data).digest(), [])


def scan(index: Index, target: str, paths: list[Path]) -> tuple[dict, dict]:
    best, same = {}, {}
    for path in paths:
        scores, identical = index.compare(content(path, target))
        for name, score in scores.items():
            if score > best.get(name, (0, ""))[0]:
                best[name] = (score, path.name)
        same |= dict.fromkeys(identical, path.name)
    return best, same


def summarize(seeds: dict[str, bytes], best: dict, same: dict) -> dict:
    long = [name for name, data in seeds.items() if len(data) >= SHORT]
    scores = sorted(best.get(name, (0, ""))[0] for name in long)
    return {"seeds": len(seeds), "short": len(seeds) - len(long),
            "identical_short": sorted(name for name in same if len(seeds[name]) < SHORT),
            "identical": sorted(name for name in same if len(seeds[name]) >= SHORT),
            "similar": {name: round(best[name][0], 3) for name in long if best.get(name, (0,))[0] >= SIMILAR},
            "median": round(scores[len(scores) // 2], 4), "p95": round(scores[int(len(scores) * 0.95)], 4),
            "max": round(scores[-1], 4)}


def main() -> None:
    llm, reference, output = map(Path, sys.argv[1:])
    report = {}
    for target in ("cjson", "libarchive"):
        seeds = {f"{path.parent.parent.name}/{path.name}": content(path, target)
                 for path in sorted((llm / target / "llm").glob("g*/seeds/*"))}
        index, files = Index(seeds), sorted((reference / target / "C3").iterdir())
        best, same = {}, {}
        with ProcessPoolExecutor(8) as pool:
            jobs = [pool.submit(scan, index, target, files[i:i + CHUNK]) for i in range(0, len(files), CHUNK)]
            for job in jobs:
                found, identical = job.result()
                same |= identical
                for name, score in found.items():
                    best[name] = max(best.get(name, (0, "")), score)
        report[target] = summarize(seeds, best, same)
        print(target, json.dumps({k: v for k, v in report[target].items() if not isinstance(v, (list, dict))}))
    output.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
