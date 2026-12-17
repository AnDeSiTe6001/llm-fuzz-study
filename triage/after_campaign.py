#!/usr/bin/env python3
"""主實驗結束後，把存下的 crash 檔分群，再用 UBSan 重播所有輸入。在 run-ubsan 映像檔裡執行（make crashes）。

  after_campaign.py <實驗資料夾> <私人資料夾>

私人資料夾必須在 repo 以外，因為裡面有重現檔和呼叫堆疊：
  codes.json     分群鍵 → 代號，只會增加
  groups.json    每一群的分群鍵，以及在哪些執行出現
  samples/       每一群的每個位置，各留一個最小的檔案和它的報告
  summary.json   只有代號和次數，看過之後可以複製成 results/main/crashes.json
"""
from __future__ import annotations

import argparse
import re
import shutil
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path

from measure import BATCH, REPLAY_FLAGS
from run_slot import HARNESS, read_json, seed_folder, write_json
from status import finished_trials

from triage import HEADER, STACKLESS_ERRORS, Report, Target, classify, parse_report, run_command, triage_file

SOURCE_ROOTS = {"cjson": "/src/cjson", "libarchive": "/src/libarchive/libarchive",
                "libconfuse": "/src/libconfuse/src"}
RUNNING = re.compile(r"^Running: (.+)$", re.MULTILINE)


@dataclass(frozen=True)
class Finding:
    """一個檔案造成的一個錯誤。"""

    kind: str  # 主實驗存檔時的種類（crash、timeout、oom），或 ubsan
    file: Path
    result: dict  # triage.classify 的結果；bucket 是 None 代表重跑時沒有重現
    report: str


def target_for(name: str, build: str, fuzz: Path) -> Target:
    return Target(name, fuzz / name / build / HARNESS[name], (SOURCE_ROOTS[name],))


def replay_crash(target: Target, path: Path) -> Finding:
    """檔名是 crash-<SHA-1>、timeout-<SHA-1> 或 oom-<SHA-1>。"""
    return Finding(path.name.rsplit("-", 1)[0], path, *triage_file(target, path))


def reports_in(output: str) -> Iterator[str]:
    """把一段輸出切成一份一份的錯誤報告。"""
    for start, end in pairwise([*(match.start() for match in HEADER.finditer(output)), len(output)]):
        yield output[start:end]


def replay_ubsan(target: Target, files: list[Path]) -> list[Finding]:
    """用 UBSan 建置重播一批輸入。

    同一個位置在每個程序裡只回報一次，所以記下的是這一批裡第一個碰到它的檔案。
    程序中途停止時，從停住的下一個檔案繼續。
    """
    found = []
    while files:
        code, log = run_command([target.binary, *REPLAY_FLAGS, *files[:BATCH]], 3600, extra_ubsan="halt_on_error=0")
        _, *pieces = RUNNING.split(log)
        ran = list(zip(pieces[::2], pieces[1::2], strict=True))
        if code is None or not ran:
            raise RuntimeError(f"{target.binary} 沒有正常執行（結束碼 {code}）：\n{log[-2000:]}")
        for name, output in ran:
            reports = [(parse_report(text), text) for text in reports_in(output)]
            if code and name == ran[-1][0] and not reports:
                reports = [(Report(f"no-report-exit-{code}"), output)]
            found += [Finding("ubsan", Path(name), classify(report, target.name, target.binary.name,
                                                            target.source_roots), text) for report, text in reports]
        files = files[len(ran):]
    return found


def replay_all(campaign: Path, fuzz: Path, seeds: Path, jobs: int) -> dict[tuple[str, str, int], list[Finding]]:
    """{(目標, 配置, 編號): 這次執行找到的錯誤}。只看完整的 block，和覆蓋率相同。"""
    trials = {}
    for folder in finished_trials(campaign):
        run = read_json(folder / "started.json")
        trials[run["target"], run["config"], run["trial"]] = folder, seed_folder(seeds, run)
    with ThreadPoolExecutor(jobs) as pool:
        crashes, replays = {}, {}
        for run, (folder, initial) in trials.items():
            asan, ubsan = (target_for(run[0], build, fuzz) for build in ("asan", "ubsan"))
            crashes[run] = [pool.submit(replay_crash, asan, path) for path in sorted((folder / "crashes").iterdir())]
            for inputs in (initial, folder / "corpus"):
                if inputs not in replays:  # 同一組種子會被好幾次執行共用，只重播一次
                    replays[inputs] = pool.submit(replay_ubsan, ubsan, sorted(inputs.iterdir()))
        return {run: [*(job.result() for job in crashes[run]), *replays[initial].result(),
                      *replays[folder / "corpus"].result()] for run, (folder, initial) in sorted(trials.items())}


def name_groups(runs: dict, known: dict[str, str]) -> dict[str, str]:
    """分群鍵 → 代號。已經用過的代號不變，因為 Issue 和報告可能引用過。"""
    codes = dict(known)
    for (target, *_), findings in runs.items():
        for finding in findings:
            if (bucket := finding.result["bucket"]) and bucket not in codes:
                used = [int(code.rsplit("-", 1)[1]) for code in codes.values() if code.startswith(f"{target}-")]
                codes[bucket] = f"{target}-{max(used, default=0) + 1}"
    return codes


def collect(runs: dict, codes: dict[str, str]) -> dict[str, dict]:
    """每一群的完整資料。samples 是每個位置最小的那個檔案。"""
    groups: dict[str, dict] = {}
    for run, findings in runs.items():
        for finding in findings:
            if not (bucket := finding.result["bucket"]):
                continue
            group = groups.setdefault(codes[bucket], {
                "bucket": bucket, "key": finding.result["key"], "kinds": set(), "runs": set(), "samples": {}})
            group["kinds"].add(finding.kind)
            group["runs"].add("/".join(map(str, run)))
            smallest = group["samples"].setdefault(finding.result["fine"], finding)
            if finding.file.stat().st_size < smallest.file.stat().st_size:
                group["samples"][finding.result["fine"]] = finding
    return groups


def summarize(runs: dict, codes: dict[str, str]) -> dict:
    """可以公開的部分：每種配置存下幾個檔案、有幾次執行碰到每個代號。"""
    table: dict[str, dict] = {}
    for (target, config, _), findings in runs.items():
        row = table.setdefault(target, {}).setdefault(config, {
            "runs": 0, "files": Counter(), "not_reproduced": 0, "crash": Counter(), "ubsan": Counter()})
        row["runs"] += 1
        row["files"].update(finding.kind for finding in findings if finding.kind != "ubsan")
        row["not_reproduced"] += sum(not finding.result["bucket"] for finding in findings)
        # 逾時和記憶體超量沒有可靠的堆疊，只算檔案數，不算進 crash 的群數
        real = [finding for finding in findings
                if finding.result["bucket"] and finding.result["error"] not in STACKLESS_ERRORS]
        for kind in ("crash", "ubsan"):
            row[kind].update({codes[finding.result["bucket"]] for finding in real
                              if (finding.kind == "ubsan") == (kind == "ubsan")})
    return table


def save(out: Path, runs: dict, codes: dict[str, str]) -> None:
    shutil.rmtree(out / "samples", ignore_errors=True)
    listing = {}
    for code, group in collect(runs, codes).items():
        folder = out / "samples" / code
        folder.mkdir(parents=True)
        samples = {}
        for number, (fine, finding) in enumerate(sorted(group["samples"].items()), 1):
            shutil.copyfile(finding.file, folder / str(number))
            (folder / f"{number}.txt").write_text(finding.report, encoding="utf-8")
            samples[f"{code}/{number}"] = {"fine": fine, "file": str(finding.file)}
        listing[code] = group | {"kinds": sorted(group["kinds"]), "runs": sorted(group["runs"]), "samples": samples}
    write_json(out / "codes.json", codes)
    write_json(out / "groups.json", listing)
    write_json(out / "summary.json", summarize(runs, codes))


def main() -> None:
    parser = argparse.ArgumentParser(description="把主實驗的 crash 分群，並用 UBSan 重播所有輸入")
    parser.add_argument("campaign", type=Path)
    parser.add_argument("out", type=Path, help="repo 以外的私人資料夾")
    parser.add_argument("--jobs", type=int, default=8)
    parser.add_argument("--fuzz", type=Path, default=Path("/fuzz"))
    parser.add_argument("--seeds", type=Path, default=Path("/seeds"))
    args = parser.parse_args()

    runs = replay_all(args.campaign, args.fuzz, args.seeds, args.jobs)
    known = args.out / "codes.json"
    save(args.out, runs, name_groups(runs, read_json(known) if known.exists() else {}))
    print((args.out / "summary.json").read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
