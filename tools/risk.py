#!/usr/bin/env python3
"""依固定規則替每種格式評風險等級，決定各分到多少 LLM 種子。

  risk.py <試跑的 modules.json>    把試跑的覆蓋率併入 results/risk/risk.json

等級只由三個數字決定：分支判斷數、弱點紀錄、C0 試跑 10 分鐘後仍未覆蓋的 branch 數。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW, TABLE = ROOT / "results/risk/risk_data.json", ROOT / "results/risk/risk.json"

# 每個因素 1 到 3 分：達到第一個數字得 3 分，達到第二個數字得 2 分，其餘 1 分
LIMITS = {
    "libarchive": {"decisions": (500, 100), "history": (10, 3), "uncovered": (800, 200)},
    # cJSON 只有一個檔案，而且 C0 在 10 分鐘內就覆蓋了 C3 能覆蓋的所有 branch，第三個因素分不出高低
    "cjson": {"decisions": (40, 20), "history": (3, 2)},
}
# 總分換成等級：達到第一個數字是 high，達到第二個數字是 medium
LEVELS = {"libarchive": (8, 5), "cjson": (5, 3)}

FORMATS = ("7zip", "ar", "cab", "cpio", "iso9660", "lha", "mtree", "rar", "rar5", "tar", "warc", "xar", "zip")
FILTERS = ("bzip2", "compress", "gzip", "lz4", "rpm", "uu", "xz")
# 提示詞裡的格式對應到風險資料的哪些模組
MODULES = {
    "libarchive": {**{name: [f"format_{name}"] for name in FORMATS},
                   **{name: [f"filter_{name}"] for name in FILTERS},
                   # 三種格式共用同一個檔案
                   "lzma": ["filter_xz"], "lzip": ["filter_xz"]},
    "cjson": {"string": ["string_parsing"], "number": ["number_parsing"], "container": ["array_object_parsing"],
              "layout": ["minify", "entry_dispatch_memory"]},
}


def factors(row: dict) -> dict[str, int]:
    return {"decisions": row["decisions"], "history": row["cves"] + row["fixes"],
            "uncovered": row.get("branches", 0) - row.get("covered", 0)}


def score(target: str, row: dict) -> int:
    values = factors(row)
    return sum(1 + (values[factor] >= medium) + (values[factor] >= high)
               for factor, (high, medium) in LIMITS[target].items())


def level(target: str, row: dict) -> str:
    high, medium = LEVELS[target]
    total = score(target, row)
    return "high" if total >= high else "medium" if total >= medium else "low"


def build(pilot: dict) -> dict:
    raw = json.loads(RAW.read_text(encoding="utf-8"))
    table = {}
    for target, formats in MODULES.items():
        summary = {row["module"]: row for row in raw["summary"][target]}
        files = {row["module"]: row["files"] for row in raw["complexity"][target]}
        table[target] = {}
        for name, modules in formats.items():
            rows = [summary[module] for module in modules]
            entry = {"lines": sum(row["code_lines"] for row in rows),
                     "decisions": sum(row["decision_points"] for row in rows),
                     "cves": sum(row["cves"] for row in rows),
                     "fixes": sum(row["fixes_without_cve"] + row["more_fixes_from_pull_requests"] for row in rows)}
            if target == "libarchive":
                covered = [pilot[path.rsplit("/", 1)[-1]][1] for module in modules for path in files[module]]
                entry |= {"covered": sum(hit for hit, _ in covered), "branches": sum(total for _, total in covered)}
            table[target][name] = entry
    return table


def main() -> None:
    runs = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))["runs"]
    table = build(runs["libarchive/C0/1"])
    TABLE.write_text(json.dumps(table, indent=1) + "\n", encoding="utf-8", newline="\n")
    for target, rows in table.items():
        for name, row in rows.items():
            print(f"{target:11}{name:11}{score(target, row):3}  {level(target, row):7} {row}")


if __name__ == "__main__":
    main()
