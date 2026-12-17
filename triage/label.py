#!/usr/bin/env python3
"""找出每個 Fuzzgoat crash 真正的原因，作為替分群評分的正確答案。

同一個檔案跑過每一個「只關掉一個 bug」的建置：關掉誰會讓第一份報告消失或改變，
答案就是誰。這個判定只比較報告有沒有變，不看分群鍵，所以可以拿來替分群鍵評分。
Klees 等人（2018）也是用「哪個修正讓 crash 消失」來標記。

用法（在 base-builder 容器裡，先執行 docker/build_fuzzgoat.sh）：
  標記 crash 檔：  python3 triage/label.py <建置資料夾> --output labels.json <crash 檔或資料夾>...
  檢查固定輸入：  python3 triage/label.py <建置資料夾> --check triage/ground_truth.json
"""

import argparse
import json
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from triage import Report, Target, classify, list_files, reproduce

PLANTED = ("use_after_free", "object_over_read", "invalid_free", "null_read")
BUGS = (*PLANTED, "escape_over_read", "literal_over_read")
BUILDS = ("all_on", *(f"no_{bug}" for bug in BUGS), "no_planted")

HARNESS = "fuzzgoat_fuzzer"
SOURCE_ROOTS = ("/src/fuzzgoat",)  # 由 docker/build_fuzzgoat.sh 的 -ffile-prefix-map 固定


def decide(reports: dict[str, Report | None]) -> str | None:
    """由每個建置的第一份報告決定是哪個 bug；沒有唯一答案時回傳 None。"""
    baseline = reports["all_on"]
    changed = [bug for bug in BUGS if reports[f"no_{bug}"] != baseline]
    if baseline is None or len(changed) != 1:
        return None
    # 交叉檢查：關掉全部四個植入的 bug 時，只有植入的 bug 造成的報告才會變。
    planted_matters = reports["no_planted"] != baseline
    return changed[0] if planted_matters == (changed[0] in PLANTED) else None


def describe(report: Report | None) -> str | None:
    """報告的一行摘要，例如 heap-use-after-free READ json_parse_ex fuzzgoat.c:643。"""
    if report is None:
        return None
    result = classify(report, "fuzzgoat", HARNESS, SOURCE_ROOTS)
    parts = [result["error"], result["access"], *result["functions"][:1], result["location"]]
    return " ".join(part for part in parts if part)


def label_file(builds: Path, crash_file: Path) -> dict:
    """在每個建置各跑一次，回傳標記和 all_on 的分群結果。"""
    reports = {
        build: reproduce(Target("fuzzgoat", builds / build / HARNESS, SOURCE_ROOTS), crash_file)[0]
        for build in BUILDS
    }
    return {
        "file": str(crash_file),
        "label": decide(reports),
        **classify(reports["all_on"], "fuzzgoat", HARNESS, SOURCE_ROOTS),
        "reports": {build: describe(report) for build, report in reports.items()},
    }


def label_files(builds: Path, files: list[Path], jobs: int) -> list[dict]:
    with ThreadPoolExecutor(jobs) as pool:
        return list(pool.map(lambda path: label_file(builds, path), files))


def check(builds: Path, ground_truth: dict, jobs: int) -> list[str]:
    """重跑固定輸入，回傳和紀錄不同的地方。"""
    expected = ground_truth["inputs"]
    with tempfile.TemporaryDirectory() as folder:
        files = []
        for entry in expected:
            path = Path(folder, entry["name"])
            path.write_bytes(entry["input"].encode("latin-1"))
            files.append(path)
        actual = label_files(builds, files, jobs)

    differences = []
    for entry, result in zip(expected, actual, strict=True):
        for field in ("label", "key", "location"):
            if entry[field] != result[field]:
                differences.append(
                    f"{entry['name']} 的 {field}：預期 {entry[field]}，實際 {result[field]}"
                )
    return differences


def main() -> None:
    parser = argparse.ArgumentParser(description="用關掉 bug 的建置標記 Fuzzgoat crash")
    parser.add_argument("builds", type=Path, help="docker/build_fuzzgoat.sh 的輸出資料夾")
    parser.add_argument("inputs", nargs="*", type=Path, help="crash 檔或資料夾")
    parser.add_argument("--check", type=Path, help="檢查這個正確答案檔裡的固定輸入")
    parser.add_argument("--output", type=Path, help="標記結果的 JSON 檔")
    parser.add_argument("--jobs", type=int, default=1, help="同時執行幾個")
    args = parser.parse_args()
    if bool(args.check) == bool(args.inputs) or bool(args.output) != bool(args.inputs):
        parser.error("請給 --check，或給 crash 檔和 --output")

    if args.check:
        ground_truth = json.loads(args.check.read_text(encoding="utf-8"))
        differences = check(args.builds, ground_truth, args.jobs)
        if differences:
            sys.exit("和正確答案不同：\n" + "\n".join(differences))
        print(f"{len(ground_truth['inputs'])} 個固定輸入都符合正確答案")
        return

    results = label_files(args.builds, list_files(args.inputs), args.jobs)
    args.output.write_text(
        json.dumps({"files": results}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    undecided = sum(result["label"] is None for result in results)
    print(f"標記了 {len(results) - undecided} 個檔案，{undecided} 個無法判定")


if __name__ == "__main__":
    main()
