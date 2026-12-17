"""主實驗之後的 crash 分類。報告取自 tests/logs/ 裡的真實紀錄。"""
import json
from pathlib import Path

import after_campaign
import pytest
from after_campaign import Finding, name_groups, replay_all, replay_ubsan, save, summarize
from run_slot import Attempt, write_json

from triage import Target, classify, parse_report

LOGS = Path(__file__).with_name("logs")
TARGET = Target("fuzzgoat", Path("fuzzgoat_fuzzer"), ("/src/fuzzgoat",))


def output_of(name: str) -> str:
    """真實紀錄裡，執行那個檔案時的輸出。"""
    return (LOGS / f"{name}.txt").read_text(encoding="utf-8").split("Running: ", 1)[1].split("\n", 1)[1]


def finding(kind: str, log: str, path: Path) -> Finding:
    report = parse_report((LOGS / f"{log}.txt").read_text(encoding="utf-8"))
    return Finding(kind, path, classify(report, TARGET.name, TARGET.binary.name, TARGET.source_roots), log)


@pytest.fixture
def fake_fuzzer(monkeypatch):
    """依檔名的第一個字決定結果；結束碼不是 0 時，後面的檔案不會執行。回傳每次執行收到的檔案。"""
    behaviour = {"ok": ("Executed\n", 0), "overflow": (output_of("ubsan_integer_overflow"), 0),
                 "null": (output_of("ubsan_null"), 0), "timeout": (output_of("timeout"), 70), "silent": ("", 9)}
    calls = []

    def run(command, _, extra_ubsan):
        assert extra_ubsan == "halt_on_error=0"
        files = command[1 + len(after_campaign.REPLAY_FLAGS):]
        calls.append([path.name for path in files])
        log = "INFO: Seed: 1\n"
        for path in files:
            output, code = behaviour[path.name.split("-")[0]]
            log += f"Running: {path}\n{output}"
            if code:
                return code, log
        return 0, log

    monkeypatch.setattr(after_campaign, "run_command", run)
    return calls


def test_every_error_in_a_batch_is_found(fake_fuzzer):
    files = [Path(name) for name in ("ok-1", "overflow-1", "timeout-1", "null-1", "ok-2")]
    found = [(item.file.name, item.result["error"]) for item in replay_ubsan(TARGET, files)]
    assert found == [("overflow-1", "signed-integer-overflow"), ("timeout-1", "timeout"),
                     ("null-1", "null-pointer-use")]
    # 程序在逾時的檔案停止，要從下一個檔案繼續
    assert fake_fuzzer == [["ok-1", "overflow-1", "timeout-1", "null-1", "ok-2"], ["null-1", "ok-2"]]


def test_silent_death_is_reported(fake_fuzzer):
    found, = replay_ubsan(TARGET, [Path("silent-1"), Path("ok-1")])
    assert found.result["error"] == "no-report-exit-9" and fake_fuzzer[-1] == ["ok-1"]


def test_batches_cover_every_file(fake_fuzzer, monkeypatch):
    monkeypatch.setattr(after_campaign, "BATCH", 2)
    assert replay_ubsan(TARGET, [Path(f"ok-{number}") for number in range(5)]) == []
    assert fake_fuzzer == [["ok-0", "ok-1"], ["ok-2", "ok-3"], ["ok-4"]]


def make_runs(folder: Path) -> dict:
    """C0 有兩次執行碰到同一個 crash，其中一次還有一個逾時和一個沒有重現的檔案。"""
    paths = [folder / name for name in ("big", "small", "slow", "gone", "seed")]
    for size, path in zip((90, 10, 5, 5, 5), paths, strict=True):
        path.write_bytes(b"x" * size)
    big, small, slow, gone, seed = paths
    return {
        ("fuzzgoat", "C0", 1): [finding("crash", "bad_free", big), finding("timeout", "timeout", slow),
                                finding("crash", "no_crash", gone)],
        ("fuzzgoat", "C0", 2): [finding("crash", "bad_free", small), finding("crash", "bad_free", big),
                                finding("ubsan", "ubsan_null", seed)],
    }


def test_summary_counts_runs_and_hides_details(tmp_path):
    runs = make_runs(tmp_path)
    codes = name_groups(runs, {})
    summary = summarize(runs, codes)
    row = summary["fuzzgoat"]["C0"]
    assert row["runs"] == 2 and row["files"] == {"crash": 4, "timeout": 1} and row["not_reproduced"] == 1
    assert list(row["crash"].values()) == [2]  # 一群，出現在兩次執行；逾時不算 crash
    assert list(row["ubsan"].values()) == [1]
    # summary.json 會放進公開的 repo，不能有函式名稱、錯誤類型或檔名
    text = json.dumps(summary)
    assert not any(word in text for word in ("free", "SEGV", "null", "fuzzgoat.c", "small"))


def test_codes_stay_the_same(tmp_path):
    runs = make_runs(tmp_path)
    codes = name_groups(runs, {})
    assert sorted(codes.values()) == ["fuzzgoat-1", "fuzzgoat-2", "fuzzgoat-3"]
    known = {bucket: code for bucket, code in codes.items() if code == "fuzzgoat-3"}
    again = name_groups(runs, known)
    assert again.items() >= known.items() and len(set(again.values())) == 3


def test_smallest_file_of_each_location_is_kept(tmp_path):
    runs, out = make_runs(tmp_path), tmp_path / "private"
    out.mkdir()
    save(out, runs, name_groups(runs, {}))
    groups = json.loads((out / "groups.json").read_text(encoding="utf-8"))
    crash = next(group for group in groups.values() if "bad-free" in group["key"])
    assert crash["runs"] == ["fuzzgoat/C0/1", "fuzzgoat/C0/2"]
    (name, sample), = crash["samples"].items()
    assert sample["file"].endswith("small") and (out / "samples" / name).stat().st_size == 10
    assert (out / "samples" / f"{name}.txt").read_text(encoding="utf-8") == "bad_free"


def test_shared_seeds_are_replayed_once(tmp_path, monkeypatch):
    slots = [{"target": "cjson", "config": config, "trial": 1} for config in ("C1", "C2")]
    write_json(tmp_path / "schedule.json", {"blocks": [{"id": "b", "slots": slots}]})
    attempt = Attempt(tmp_path / "b", 1, 2)
    for slot, run in enumerate(slots):
        attempt.mark(slot, "started", **run)
        attempt.mark(slot, "done")
        for name in ("corpus", "crashes"):
            (attempt.slot(slot) / name).mkdir()
        (attempt.slot(slot) / "corpus" / f"new-{slot}").write_bytes(b"")
    (attempt.slot(1) / "crashes/crash-1").write_bytes(b"")
    seeds = tmp_path / "seeds/cjson/llm/g01/seeds"
    seeds.mkdir(parents=True)
    (seeds / "seed").write_bytes(b"")
    replayed = []
    monkeypatch.setattr(after_campaign, "replay_crash", lambda target, path: path.name)
    monkeypatch.setattr(after_campaign, "replay_ubsan",
                        lambda target, files: replayed.append(files[0].name) or [path.name for path in files])
    assert replay_all(tmp_path, tmp_path, tmp_path / "seeds", 1) == {
        ("cjson", "C1", 1): ["seed", "new-0"], ("cjson", "C2", 1): ["crash-1", "seed", "new-1"]}
    assert sorted(replayed) == ["new-0", "new-1", "seed"]
