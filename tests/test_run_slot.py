import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest
import run_slot
from run_slot import FLAGS, Attempt, build_command, fuzzer_stats, open_attempt, supervise
from schedule import CONFIGS, make_blocks

RUNNER = Path(run_slot.__file__)
# 假的 fuzzer：在語料資料夾留一個檔案，跑滿 -max_total_time 之後結束
FAKE_FUZZER = """#!/usr/bin/env python3
import sys, time, pathlib, signal
options = dict(a[1:].split("=", 1) for a in sys.argv[1:] if a.startswith("-"))
corpus = pathlib.Path([a for a in sys.argv[1:] if not a.startswith("-")][0])
assert signal.getsignal(signal.SIGPIPE) == signal.SIG_IGN
(corpus / "new").write_bytes(b"x")
print("#10: cov: 5 ft: 6 corp: 7 exec/s: 8 oom/timeout/crash: 0/1/2 time: 1s job: 1 dft_time: 0", flush=True)
seconds = float(options["max_total_time"])
time.sleep(0.1 if seconds == EXITS_EARLY else seconds + 0.1)
"""
EXITS_EARLY = 60  # 時間設成這個值時，假的 fuzzer 會提早結束


# ---------- 排程與指令 ----------

def test_schedule_covers_every_trial_once():
    blocks = make_blocks("libarchive", range(1, 11), 7200)
    runs = [(slot["config"], slot["trial"]) for block in blocks for slot in block["slots"]]
    assert sorted(runs) == [(config, trial) for config in CONFIGS for trial in range(1, 11)]
    assert all(sorted(slot["config"] for slot in block["slots"]) == sorted(CONFIGS * 2) for block in blocks)
    assert blocks == make_blocks("libarchive", range(1, 11), 7200)


def test_committed_schedules_can_be_regenerated():
    def committed(name):
        return json.loads(RUNNER.with_name(name).read_text(encoding="utf-8"))["blocks"]

    assert committed("campaign.json") == [*make_blocks("libarchive", range(1, 11), 7200),
                                          *make_blocks("cjson", range(1, 11), 1800)]
    assert committed("stage_c.json") == make_blocks("libconfuse", range(1, 9), 10800, ("C0", "C2"))


def test_only_seeds_and_dictionary_differ_between_configs():
    def command(config):
        run = {"target": "libarchive", "config": config, "trial": 3}
        return build_command(Path("/fuzz"), Path("/seeds"), run, 7200, Path("/data/x"))

    seeds = {config: Path(command(config)[-1]).as_posix() for config in CONFIGS}
    assert seeds == {"C0": "/seeds/libarchive/C0", "C1": "/seeds/libarchive/llm/g03/seeds",
                     "C2": "/seeds/libarchive/llm/g03/seeds", "C3": "/seeds/libarchive/C3"}
    with_dictionary = [config for config in CONFIGS if any(part.startswith("-dict") for part in command(config))]
    assert with_dictionary == ["C2"]
    shared = {tuple(part for part in command(config)[:-1] if not part.startswith("-dict")) for config in CONFIGS}
    assert len(shared) == 1 and set(FLAGS) < set(command("C0"))


def test_status_line(tmp_path):
    log = tmp_path / "fuzzer.log"
    log.write_bytes(b"#1: cov: 2 ft: 3 corp: 4 exec/s: 5 oom/timeout/crash: 0/0/0 time: 1s job: 1 dft_time: 0\n"
                    b"ERROR: something\n"
                    b"#900: cov: 20 ft: 30 corp: 40 exec/s: 50 oom/timeout/crash: 1/2/3 time: 9s job: 2 dft_time: 0\n")
    assert fuzzer_stats(log) == {"execs": 900, "cov": 20, "ft": 30, "corp": 40, "rate": 50,
                                 "ooms": 1, "timeouts": 2, "crashes": 3}
    log.write_bytes(b"INFO: Seed: 1\n")
    assert fuzzer_stats(log) == {}


# ---------- 嘗試的狀態 ----------

def test_interrupted_slot_spoils_the_attempt(tmp_path):
    attempt = Attempt(tmp_path, 1, 2)
    attempt.mark(0, "started")
    attempt.mark(1, "started")
    attempt.mark(1, "done")
    assert open_attempt(tmp_path, 2, 0).number == 2
    assert "重新啟動" in json.loads((attempt.slot(0) / "failed.json").read_text(encoding="utf-8"))["reason"]


def test_finished_slot_waits_in_the_same_attempt(tmp_path):
    attempt = Attempt(tmp_path, 1, 2)
    for slot in (0, 1):
        attempt.mark(slot, "started")
    attempt.mark(0, "done")
    assert open_attempt(tmp_path, 2, 0).number == 1
    attempt.mark(1, "done")
    assert open_attempt(tmp_path, 2, 0) is None


def test_block_is_given_up_after_too_many_failures(tmp_path):
    Attempt(tmp_path, run_slot.MAX_ATTEMPTS, 1).mark(0, "failed", reason="x")
    with pytest.raises(run_slot.Stuck):
        open_attempt(tmp_path, 1, 0)


class FakeProcess:
    """不會結束的程序。每次等待，時鐘就前進指定的秒數。"""

    def __init__(self, clock, steps):
        self.clock, self.steps = clock, iter(steps)

    def wait(self, timeout):
        self.clock[0] += next(self.steps)
        raise subprocess.TimeoutExpired("fuzzer", timeout)

    def poll(self):
        return None


@pytest.mark.parametrize(("steps", "reason"), [
    ([10, 10, 3600], "心跳中斷 3600 秒"),   # 電腦睡眠之後醒來
    ([10] * 60, "沒有在時間內結束"),
])
def test_supervision_stops_bad_runs(tmp_path, monkeypatch, steps, reason):
    clock = [1000.0]
    monkeypatch.setattr(run_slot.time, "time", lambda: clock[0])
    (tmp_path / "corpus").mkdir()
    problem = supervise(FakeProcess(clock, steps), Attempt(tmp_path, 1, 1), 1000.0, 60, tmp_path)
    assert reason in problem


# ---------- 真的開多個程序 ----------

posix_only = pytest.mark.skipif(os.name == "nt", reason="執行器只在 Linux 容器裡執行")


class Campaign:
    def __init__(self, root: Path, *seconds: int):
        """每個 block 的秒數。"""
        self.root, self.folder = root, root / "data"
        fuzzer = root / "fuzz/cjson/asan/cjson_read_fuzzer"
        fuzzer.parent.mkdir(parents=True)
        fuzzer.write_text(FAKE_FUZZER.replace("EXITS_EARLY", str(EXITS_EARLY)))
        fuzzer.chmod(fuzzer.stat().st_mode | stat.S_IXUSR)
        (root / "seeds/cjson/C0").mkdir(parents=True)
        (root / "seeds/cjson/C0/a").write_bytes(b"0000{}\0")
        self.folder.mkdir()
        slots = [{"target": "cjson", "config": "C0", "trial": trial} for trial in (1, 2, 3)]
        schedule = {"blocks": [{"id": f"b{n}", "seconds": limit, "slots": slots} for n, limit in enumerate(seconds)]}
        (self.folder / "schedule.json").write_text(json.dumps(schedule))

    def launch(self, slot: int) -> subprocess.Popen:
        return subprocess.Popen(
            [sys.executable, str(RUNNER), "--slot", str(slot), "--campaign", str(self.folder),
             "--fuzz", str(self.root / "fuzz"), "--seeds", str(self.root / "seeds"), "--exit-when-finished"],
            env={**os.environ, "SLOT_HEARTBEAT": "0.5"})

    def states(self, block: str) -> dict[str, list[str]]:
        return {attempt.name: sorted(path.stem for path in attempt.glob("slot-*/*.json") if path.stem != "ready")
                for attempt in sorted((self.folder / block).iterdir())}


def wait_until(condition, seconds=20):
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, "等太久"
        time.sleep(0.05)


@posix_only
def test_uninterrupted_campaign_finishes_every_block(tmp_path):
    campaign = Campaign(tmp_path, 1, 1)
    slots = [campaign.launch(slot) for slot in range(3)]
    assert [slot.wait(30) for slot in slots] == [0, 0, 0]
    for block in ("b0", "b1"):
        assert campaign.states(block) == {"attempt-1": ["done"] * 3 + ["started"] * 3}
    done = json.loads((campaign.folder / "b0/attempt-1/slot-0/done.json").read_text())
    assert done["execs"] == 10 and done["elapsed"] >= 1


@posix_only
def test_killed_slot_makes_the_whole_block_run_again(tmp_path):
    campaign = Campaign(tmp_path, 6)
    slots = [campaign.launch(slot) for slot in range(3)]
    first = campaign.folder / "b0/attempt-1"
    wait_until(lambda: len(list(first.glob("slot-*/corpus/new"))) == 3)
    slots[1].kill()
    slots[1].wait()
    slots[1] = campaign.launch(1)
    assert [slot.wait(40) for slot in slots] == [0, 0, 0]
    states = campaign.states("b0")
    assert states["attempt-1"].count("failed") == 3 and "done" not in states["attempt-1"]
    assert states["attempt-2"] == ["done"] * 3 + ["started"] * 3


@posix_only
def test_block_that_always_fails_is_skipped(tmp_path):
    campaign = Campaign(tmp_path, EXITS_EARLY, 1)
    slots = [campaign.launch(slot) for slot in range(3)]
    assert [slot.wait(90) for slot in slots] == [0, 0, 0]
    assert len(campaign.states("b0")) == run_slot.MAX_ATTEMPTS
    assert not list(campaign.folder.glob("b0/*/*/done.json"))
    assert campaign.states("b1") == {"attempt-1": ["done"] * 3 + ["started"] * 3}


@posix_only
def test_slot_killed_before_the_start_can_come_back(tmp_path):
    campaign = Campaign(tmp_path, 1)
    # 前一個容器已經建好資料夾，但還沒開始執行就結束了
    (campaign.folder / "b0/attempt-1/slot-0/corpus").mkdir(parents=True)
    slots = [campaign.launch(slot) for slot in range(3)]
    assert [slot.wait(30) for slot in slots] == [0, 0, 0]
    assert campaign.states("b0") == {"attempt-1": ["done"] * 3 + ["started"] * 3}
