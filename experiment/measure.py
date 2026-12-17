#!/usr/bin/env python3
"""把每次執行留下的輸入依時間順序重播到覆蓋率建置，算出覆蓋率曲線。在容器裡執行。

libFuzzer 的 fork 模式在每個 job 結束時才把新輸入寫進語料庫，所以檔案時間是找到它的那個 job 的結束時間。
每次執行的起點（t = 0）是種子本身的覆蓋率。
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import itertools
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from run_slot import HARNESS, IGNORE_SIGPIPE, folder_digest, read_json, seed_folder, write_json
from status import finished_trials

# 只計算函式庫本身的原始碼，不含 harness 和系統標頭檔
SOURCE = {"cjson": "/src/cjson/cJSON.c", "libarchive": "/src/libarchive/libarchive/",
          "libconfuse": "/src/libconfuse/src/"}
# 和 fuzzing 時相同的長度與時間限制
REPLAY_FLAGS = ("-max_len=1048576", "-timeout=10", "-rss_limit_mb=1536")
BATCH = 500
KINDS = ("lines", "branches", "functions")


class Replayer:
    """累積一次執行的覆蓋率。"""

    def __init__(self, target: str, fuzz: Path, work: Path, base: Path | None = None):
        self.target, self.work = target, work
        self.binary = fuzz / target / "coverage" / HARNESS[target]
        self.profile = work / "total.profdata"
        self.names = itertools.count()
        self.lost: list[str] = []
        if base:
            shutil.copyfile(base, self.profile)

    def _run(self, files: list[Path]) -> list[Path]:
        """重播一批檔案。整批失敗就對半再試，最後只失去真正會 crash 或逾時的檔案。"""
        raw = self.work / f"{next(self.names)}.profraw"
        result = subprocess.run([self.binary, *REPLAY_FLAGS, *files], stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, env={**os.environ, "LLVM_PROFILE_FILE": str(raw)},
                                **IGNORE_SIGPIPE)
        if result.returncode == 0:
            return [raw]
        raw.unlink(missing_ok=True)
        if len(files) == 1:
            self.lost.append(files[0].name)
            return []
        middle = len(files) // 2
        return self._run(files[:middle]) + self._run(files[middle:])

    def add(self, files: list[Path]) -> None:
        raws = [raw for i in range(0, len(files), BATCH) for raw in self._run(files[i:i + BATCH])]
        parts = [self.profile] if self.profile.exists() else []
        if not raws:
            return
        merged = self.work / "merged.profdata"
        subprocess.run(["llvm-profdata", "merge", "-sparse", *parts, *raws, "-o", merged], check=True)
        merged.replace(self.profile)
        for raw in raws:
            raw.unlink()

    def by_file(self) -> dict[str, dict[str, list[int]]]:
        """每個原始碼檔案的 {種類: [已覆蓋, 總數]}。"""
        output = subprocess.run(["llvm-cov", "export", "-summary-only", f"-instr-profile={self.profile}", self.binary],
                                check=True, capture_output=True).stdout
        return {entry["filename"]: {kind: [entry["summary"][kind]["covered"], entry["summary"][kind]["count"]]
                                    for kind in KINDS}
                for entry in json.loads(output)["data"][0]["files"]
                if entry["filename"].startswith(SOURCE[self.target])}


def covered(files: dict) -> dict[str, int]:
    return {kind: sum(entry[kind][0] for entry in files.values()) for kind in KINDS}


def group_by_second(corpus: Path, start: float) -> list[tuple[int, list[Path]]]:
    """同一個 job 找到的輸入幾乎同時寫入，以秒為單位分組。"""
    found = sorted((max(1, round(path.stat().st_mtime - start)), path.name) for path in corpus.iterdir())
    return [(second, [corpus / name for _, name in group])
            for second, group in itertools.groupby(found, key=lambda item: item[0])]


def measure_seeds(target: str, folder: Path, fuzz: Path, cache: Path, digest: str) -> Path:
    """種子的覆蓋率。同一組種子會被多次執行共用，只算一次。"""
    result = cache / f"{target}-{digest[:16]}"
    if not (result / "seeds.json").exists():
        if folder_digest(folder)[1] != digest:
            sys.exit(f"{folder} 的內容和執行當時不同，無法算出起點的覆蓋率")
        shutil.rmtree(result, ignore_errors=True)
        result.mkdir(parents=True)
        replayer = Replayer(target, fuzz, result)
        replayer.add(sorted(folder.iterdir()))
        write_json(result / "seeds.json", {"files": replayer.by_file(), "lost": replayer.lost})
    return result


def failures(done: dict) -> dict[str, int]:
    """有幾個 job 以 crash、逾時、記憶體超量結束。

    libFuzzer 先印出累計次數，才加上剛結束的那個 job，所以最後一個 job 要另外補上。
    它的結果就是整個程序的結束碼：70 是逾時，71 是記憶體超量，其他非 0 的值是 crash。
    """
    counts = {kind: done.get(kind, 0) for kind in ("crashes", "timeouts", "ooms")}
    if code := done["exit_code"]:
        counts[{70: "timeouts", 71: "ooms"}.get(code, "crashes")] += 1
    return counts


def peak_memory(folder: Path) -> int | None:
    """每次心跳記錄的記憶體用量裡最大的一筆。

    容器的 memory.peak 從容器啟動就開始累計，會混進同一個 slot 先前的執行，所以不用。
    """
    with (folder / "heartbeat.csv").open(newline="") as stream:
        return max((int(row["memory_bytes"]) for row in csv.DictReader(stream) if row["memory_bytes"]), default=None)


def measure_trial(folder: Path, fuzz: Path, seeds: Path) -> dict:
    started, done = read_json(folder / "started.json"), read_json(folder / "done.json")
    base = read_json(seeds / "seeds.json")
    points = [{"t": 0, **covered(base["files"]), "inputs": started["seed_files"]}]
    with tempfile.TemporaryDirectory(prefix="measure-") as work:
        replayer = Replayer(started["target"], fuzz, Path(work), seeds / "total.profdata")
        files = base["files"]
        for second, group in group_by_second(folder / "corpus", started["time"]):
            replayer.add(group)
            found = replayer.by_file()
            points.append({"t": second, **covered(found), "inputs": points[-1]["inputs"] + len(group)})
            if second <= started["seconds"]:
                files = found  # 時間到之後才寫入的輸入不採計，和 stats.py 相同
    return {**{key: started[key] for key in ("target", "config", "trial", "seconds", "seed_files", "seed_sha256")},
            "attempt": int(folder.parent.name.split("-")[1]), "block": folder.parent.parent.name,
            "finished": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(done["time"])),
            "elapsed": done["elapsed"], "execs": done.get("execs"), "memory_peak": peak_memory(folder),
            **failures(done),
            **{f"{kind}_files": sum(1 for _ in (folder / "crashes").glob(f"{kind}-*"))
               for kind in ("crash", "timeout", "oom")},
            "lost_seeds": len(base["lost"]), "lost_inputs": len(replayer.lost),
            "points": points, "files": files}


def write_tables(results: list[dict], out: Path) -> None:
    results.sort(key=lambda r: (r["target"], r["config"], r["trial"]))
    out.mkdir(parents=True, exist_ok=True)
    with (out / "coverage.csv").open("w", newline="") as stream:
        table = csv.writer(stream, lineterminator="\n")
        table.writerow(["target", "config", "trial", "t", *KINDS, "inputs"])
        for run in results:
            for point in run["points"]:
                table.writerow([run["target"], run["config"], run["trial"],
                                *(point[key] for key in ("t", *KINDS, "inputs"))])
    columns = ["target", "config", "trial", "block", "attempt", "finished", "seconds", "elapsed", "seed_files",
               "lost_seeds", "lost_inputs", "execs", "crashes", "timeouts", "ooms", "crash_files", "timeout_files",
               "oom_files", "memory_peak", "seed_sha256"]
    with (out / "trials.csv").open("w", newline="") as stream:
        table = csv.DictWriter(stream, columns, extrasaction="ignore", lineterminator="\n")
        table.writeheader()
        table.writerows(results)
    modules = {f"{run['target']}/{run['config']}/{run['trial']}": {
        Path(name).name: [entry[kind] for kind in KINDS] for name, entry in run["files"].items()} for run in results}
    (out / "modules.json").write_text(json.dumps({"columns": KINDS, "runs": modules}, separators=(",", ":")) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("campaign", type=Path)
    parser.add_argument("--out", type=Path, required=True, help="CSV 輸出的資料夾")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--fuzz", type=Path, default=Path("/fuzz"))
    parser.add_argument("--seeds", type=Path, default=Path("/seeds"))
    args = parser.parse_args()

    trials = finished_trials(args.campaign)
    info = {folder: read_json(folder / "started.json") for folder in trials}
    # 量測程式或覆蓋率建置改變之後，舊的結果不能沿用，所以用兩者的 hash 當資料夾名稱
    version = hashlib.sha256(Path(__file__).read_bytes())
    for target in sorted({started["target"] for started in info.values()}):
        version.update((args.fuzz / target / "coverage" / HARNESS[target]).read_bytes())
    cache = args.campaign / "coverage" / version.hexdigest()[:12]
    cache.mkdir(parents=True, exist_ok=True)

    with ThreadPoolExecutor(args.jobs) as pool:
        seed_jobs = {}
        for started in info.values():
            key = (started["target"], started["seed_sha256"])
            if key not in seed_jobs:
                seed_jobs[key] = pool.submit(measure_seeds, started["target"], seed_folder(args.seeds, started),
                                             args.fuzz, cache, started["seed_sha256"])
        seeds = {key: job.result() for key, job in seed_jobs.items()}

        def measure(folder: Path) -> dict:
            saved = cache / f"{folder.parent.parent.name}-{folder.name}.json"
            started = info[folder]
            # 重跑過的 block 會有新的開始時間，舊的量測結果不能沿用
            if saved.exists() and (result := read_json(saved))["started"] == started["time"]:
                return result
            result = measure_trial(folder, args.fuzz, seeds[started["target"], started["seed_sha256"]])
            write_json(saved, {"started": started["time"], **result})
            print(f"{result['target']} {result['config']} #{result['trial']}：{len(result['points'])} 個時間點，"
                  f"branch {result['points'][0]['branches']} → {result['points'][-1]['branches']}", flush=True)
            return result

        results = list(pool.map(measure, trials))
    write_tables(results, args.out)


if __name__ == "__main__":
    main()
