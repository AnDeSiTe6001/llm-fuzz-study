#!/usr/bin/env python3
"""在容器裡依排程執行 fuzzing。每個容器是一個 slot，負責每個 block 裡的其中一次執行。

同一個 block 的 slot 一起開始、跑一樣久。只要有一個 slot 中斷，整個 block 就作廢重跑：
少了一個競爭 CPU 的程序，其他 slot 的執行條件也變了。

slot 之間只用共用資料夾裡的小檔案溝通：

  <campaign>/<block>/attempt-<n>/slot-<s>/ready.json    到齊了，等待一起開始
                                          started.json  開始執行，記錄完整指令
                                          done.json     跑滿時間
                                          failed.json   中斷或提早結束，這次嘗試作廢
"""
from __future__ import annotations

import argparse
import contextlib
import csv
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

# 四種配置完全相同的旗標。不設 -seed：fork 模式會把同一個值傳給每個子程序，
# 所有 job 就會用同一串亂數。
FLAGS = (
    "-fork=1", "-ignore_crashes=1", "-ignore_timeouts=1", "-ignore_ooms=1",
    "-max_len=1048576", "-timeout=10", "-rss_limit_mb=1536", "-detect_leaks=0",
)
HARNESS = {"cjson": "cjson_read_fuzzer", "libarchive": "libarchive_fuzzer", "fuzzgoat": "fuzzgoat_fuzzer",
           "libconfuse": "libconfuse_fuzzer"}

# libarchive 會把資料寫給外部解壓縮程式，程式不存在時會收到 SIGPIPE 而整個程序被終止。
# bsdtar 等使用者都會忽略這個訊號，這裡也一樣。Python 啟動時已經忽略 SIGPIPE，
# 加上這個選項，子程序就會沿用，不會恢復成預設值。
IGNORE_SIGPIPE = {"restore_signals": False}

HEARTBEAT = float(os.environ.get("SLOT_HEARTBEAT", 10))  # 秒；測試時會縮短
MAX_GAP = 6 * HEARTBEAT      # 心跳中斷超過這個時間就作廢（60 秒）
# 時間到之後，libFuzzer 會等目前的 job 做完才結束，而 job 最長 300 秒
MAX_OVERRUN = 40 * HEARTBEAT
MAX_ATTEMPTS = 20            # 睡眠和重新啟動也會用掉一次


class Stuck(Exception):
    """同一個 block 失敗太多次，不再重試。"""


def write_json(path: Path, data: dict) -> None:
    temporary = path.with_suffix(".tmp")
    with temporary.open("w", encoding="utf-8") as stream:
        stream.write(json.dumps(data, ensure_ascii=False, indent=1) + "\n")
        stream.flush()
        os.fsync(stream.fileno())  # 先寫進磁碟再換名稱，斷電時才不會留下空的檔案
    temporary.replace(path)


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class Attempt:
    """一個 block 的一次嘗試，以及每個 slot 在其中的狀態。"""

    def __init__(self, block: Path, number: int, slots: int):
        self.number, self.slots = number, range(slots)
        self.folder = block / f"attempt-{number}"

    def slot(self, slot: int) -> Path:
        return self.folder / f"slot-{slot}"

    def mark(self, slot: int, state: str, **data) -> None:
        self.slot(slot).mkdir(parents=True, exist_ok=True)
        write_json(self.slot(slot) / f"{state}.json", {"time": time.time(), **data})

    def has(self, slot: int, state: str) -> bool:
        return (self.slot(slot) / f"{state}.json").exists()

    def all(self, state: str) -> bool:
        return all(self.has(slot, state) for slot in self.slots)

    def any(self, state: str) -> bool:
        return any(self.has(slot, state) for slot in self.slots)

    def age(self, slot: int, state: str) -> float:
        """狀態檔寫入之後過了幾秒；檔案不存在就是無限久。"""
        try:
            return time.time() - read_json(self.slot(slot) / f"{state}.json")["time"]
        except FileNotFoundError:
            return float("inf")


def latest_attempt(block: Path, slots: int) -> Attempt:
    numbers = [int(path.name.split("-")[1]) for path in block.glob("attempt-*")]
    return Attempt(block, max(numbers, default=1), slots)


def open_attempt(block: Path, slots: int, slot: int) -> Attempt | None:
    """回傳這個 slot 該加入的嘗試；block 已經完成就回傳 None。"""
    attempt = latest_attempt(block, slots)
    if attempt.all("done"):
        return None
    if attempt.has(slot, "started") and not (attempt.has(slot, "done") or attempt.has(slot, "failed")):
        attempt.mark(slot, "failed", reason="容器在執行途中重新啟動")
    if attempt.any("failed"):
        attempt = Attempt(block, attempt.number + 1, slots)
    if attempt.number > MAX_ATTEMPTS:
        raise Stuck(f"{block.name} 已經失敗 {MAX_ATTEMPTS} 次")
    return attempt


def wait_for_start(attempt: Attempt, slot: int) -> bool:
    """等所有 slot 到齊再一起開始。這次嘗試已經作廢就回傳 False。"""
    while not attempt.any("failed"):
        started = [attempt.age(peer, "started") for peer in attempt.slots if attempt.has(peer, "started")]
        if started and max(started) > MAX_GAP:
            attempt.mark(slot, "failed", reason="其他 slot 已經開始，這個 slot 來不及加入")
            return False
        attempt.mark(slot, "ready")
        if all(attempt.has(peer, "started") or attempt.age(peer, "ready") < 2 * HEARTBEAT for peer in attempt.slots):
            return True
        time.sleep(HEARTBEAT / 10)
    return False


def seed_folder(seeds: Path, run: dict) -> Path:
    source = {"C0": "C0", "C3": "C3"}.get(run["config"], f"llm/g{run['trial']:02d}/seeds")
    return seeds / run["target"] / source


def build_command(fuzz: Path, seeds: Path, run: dict, seconds: int, folder: Path) -> list[str]:
    initial = seed_folder(seeds, run)
    command = [str(fuzz / run["target"] / "asan" / HARNESS[run["target"]]), *FLAGS,
               f"-max_total_time={seconds}", f"-artifact_prefix={folder / 'crashes'}/"]
    if run["config"] == "C2":
        command.append(f"-dict={initial.parent / 'dict.txt'}")
    # 第一個資料夾收新輸入，第二個只讀取
    return [*command, str(folder / "corpus"), str(initial)]


def folder_digest(folder: Path) -> tuple[int, str]:
    """檔案數，以及由檔名和內容算出的 SHA-256，用來證明這次執行用了哪些種子。"""
    digest = hashlib.sha256()
    files = sorted(path for path in folder.iterdir() if path.is_file())
    for path in files:
        digest.update(path.name.encode() + b"\0" + hashlib.sha256(path.read_bytes()).digest())
    return len(files), digest.hexdigest()


def dictionary_digest(seeds: Path, run: dict) -> str | None:
    if run["config"] != "C2":
        return None
    return hashlib.sha256((seed_folder(seeds, run).parent / "dict.txt").read_bytes()).hexdigest()


def cgroup(name: str, key: str | None = None) -> int | None:
    """讀容器的資源用量；不在 cgroup v2 裡執行時回傳 None。"""
    try:
        text = Path("/sys/fs/cgroup", name).read_text()
    except OSError:
        return None
    return int(text) if key is None else int(dict(line.split() for line in text.splitlines())[key])


STATUS_LINE = re.compile(
    rb"#(?P<execs>\d+): cov: (?P<cov>\d+) ft: (?P<ft>\d+) corp: (?P<corp>\d+) exec/s:? (?P<rate>\d+) "
    rb"oom/timeout/crash: (?P<ooms>\d+)/(?P<timeouts>\d+)/(?P<crashes>\d+)")


def fuzzer_stats(log: Path) -> dict:
    """fork 模式最後一行狀態裡的數字。"""
    with log.open("rb") as stream:
        stream.seek(max(0, log.stat().st_size - 200_000))
        found = list(STATUS_LINE.finditer(stream.read()))
    return {name: int(value) for name, value in found[-1].groupdict().items()} if found else {}


def stop(process: subprocess.Popen) -> None:
    """連同 fork 出來的子程序一起結束。"""
    if hasattr(os, "killpg"):
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, signal.SIGKILL)
    process.kill()
    process.wait()


def supervise(process: subprocess.Popen, attempt: Attempt, start: float, seconds: int, folder: Path) -> str | None:
    """每隔一段時間記錄心跳，直到 fuzzer 結束。有問題就回傳原因。"""
    last = start
    with (folder / "heartbeat.csv").open("w", newline="") as stream:
        log = csv.writer(stream)
        log.writerow(["time", "elapsed", "cpu_usec", "throttled_usec", "memory_bytes", "corpus_files"])
        while True:
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=HEARTBEAT)
            now = time.time()
            log.writerow([f"{now:.3f}", f"{now - start:.3f}", cgroup("cpu.stat", "usage_usec"),
                          cgroup("cpu.stat", "throttled_usec"), cgroup("memory.current"),
                          sum(1 for _ in os.scandir(folder / "corpus"))])
            stream.flush()
            # 電腦睡眠醒來時，系統時間會往前跳，libFuzzer 會把睡眠算進執行時間
            if abs(now - last) > MAX_GAP:
                return f"心跳中斷 {now - last:.0f} 秒"
            if process.poll() is not None:
                return None if now - start >= seconds else f"fuzzer 在 {now - start:.0f} 秒提早結束"
            if attempt.any("failed"):
                return "其他 slot 中斷"
            if now - start > seconds + MAX_OVERRUN:
                return "fuzzer 沒有在時間內結束"
            last = now


def run_trial(attempt: Attempt, slot: int, run: dict, seconds: int, fuzz: Path, seeds: Path) -> None:
    folder = attempt.slot(slot)
    for name in ("corpus", "crashes"):
        (folder / name).mkdir(exist_ok=True)  # 容器可能在建立資料夾之後、開始執行之前重新啟動
    command = build_command(fuzz, seeds, run, seconds, folder)
    count, digest = folder_digest(seed_folder(seeds, run))
    scratch = tempfile.mkdtemp(prefix="fuzz-")
    # 執行中不需要還原函式名稱，分類 crash 時會重跑一次
    options = f"{os.environ.get('ASAN_OPTIONS', '')}:symbolize=0".lstrip(":")
    start = time.time()
    attempt.mark(slot, "started", **run, seconds=seconds, command=command, asan_options=options,
                 seed_files=count, seed_sha256=digest, dict_sha256=dictionary_digest(seeds, run),
                 image=os.environ.get("IMAGE_ID"))
    with (folder / "fuzzer.log").open("wb") as log:
        process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, cwd=scratch, start_new_session=True,
                                   env={**os.environ, "TMPDIR": scratch, "ASAN_OPTIONS": options}, **IGNORE_SIGPIPE)
        problem = supervise(process, attempt, start, seconds, folder)
        stop(process)
    shutil.rmtree(scratch, ignore_errors=True)
    result = {"elapsed": time.time() - start, "exit_code": process.returncode, **fuzzer_stats(folder / "fuzzer.log")}
    if problem:
        attempt.mark(slot, "failed", reason=problem, **result)
    else:
        attempt.mark(slot, "done", **result)


def run_block(block: dict, campaign: Path, slot: int, fuzz: Path, seeds: Path) -> None:
    slots, run = len(block["slots"]), block["slots"][slot]
    while (attempt := open_attempt(campaign / block["id"], slots, slot)) is not None:
        if not attempt.has(slot, "done"):
            if not wait_for_start(attempt, slot):
                continue
            run_trial(attempt, slot, run, block["seconds"], fuzz, seeds)
        while not (attempt.all("done") or attempt.any("failed")):
            time.sleep(HEARTBEAT / 10)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--slot", type=int, required=True)
    parser.add_argument("--campaign", type=Path, required=True, help="含有 schedule.json 的資料夾")
    parser.add_argument("--fuzz", type=Path, default=Path("/fuzz"))
    parser.add_argument("--seeds", type=Path, default=Path("/seeds"))
    parser.add_argument("--exit-when-finished", action="store_true", help="測試用；平常會留在原地等待")
    args = parser.parse_args()

    for block in read_json(args.campaign / "schedule.json")["blocks"]:
        try:
            run_block(block, args.campaign, args.slot, args.fuzz, args.seeds)
        except Stuck as error:
            print(f"{error}，跳過", file=sys.stderr)  # 一個 block 有問題，不影響後面的
    write_json(args.campaign / f"finished-{args.slot}.json", {"time": time.time()})
    # 容器設定成結束就自動重啟，所以做完之後停在這裡，不能直接結束
    while not args.exit_when_finished:
        time.sleep(3600)


if __name__ == "__main__":
    main()
