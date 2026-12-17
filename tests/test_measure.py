import csv
import os

import measure
from measure import covered, finished_trials, group_by_second, write_tables
from run_slot import Attempt, write_json


def test_inputs_are_grouped_by_the_second_they_were_found(tmp_path):
    for name, found in (("a", 100.2), ("b", 103.9), ("c", 104.1), ("d", 109.0)):
        (tmp_path / name).write_bytes(b"")
        os.utime(tmp_path / name, (found, found))
    groups = [(second, [path.name for path in paths]) for second, paths in group_by_second(tmp_path, 100)]
    # 第 0 秒保留給種子本身，執行一開始就找到的輸入算第 1 秒
    assert groups == [(1, ["a"]), (4, ["b", "c"]), (9, ["d"])]


def test_coverage_is_summed_over_library_files():
    files = {"a.c": {"lines": [1, 9], "branches": [2, 9], "functions": [3, 9]},
             "b.c": {"lines": [10, 99], "branches": [20, 99], "functions": [30, 99]}}
    assert covered(files) == {"lines": 11, "branches": 22, "functions": 33}


def test_only_complete_blocks_are_measured(tmp_path):
    slots = [{"target": "cjson", "config": "C0", "trial": 1}] * 2
    write_json(tmp_path / "schedule.json", {"blocks": [{"id": "b1", "slots": slots}, {"id": "b2", "slots": slots}]})
    first, second = Attempt(tmp_path / "b1", 1, 2), Attempt(tmp_path / "b1", 2, 2)
    first.mark(0, "done")
    first.mark(1, "failed")
    for slot in (0, 1):
        second.mark(slot, "done")
    Attempt(tmp_path / "b2", 1, 2).mark(0, "done")
    assert finished_trials(tmp_path) == [second.slot(0), second.slot(1)]


def test_failed_batch_loses_only_the_bad_file(tmp_path, monkeypatch):
    class Result:
        def __init__(self, code):
            self.returncode = code

    monkeypatch.setattr(measure.subprocess, "run",
                        lambda command, **_: Result(1 if any("bad" in str(part) for part in command) else 0))
    replayer = measure.Replayer("cjson", tmp_path, tmp_path)
    files = [tmp_path / name for name in ("a", "b", "bad", "c", "d")]
    assert len(replayer._run(files)) >= 2
    assert replayer.lost == ["bad"]


def test_tables(tmp_path):
    run = {"target": "cjson", "config": "C1", "trial": 2, "block": "cjson-1", "attempt": 1, "seconds": 60,
           "points": [{"t": 0, "lines": 1, "branches": 2, "functions": 3, "inputs": 4}],
           "files": {"/src/cjson/cJSON.c": {"lines": [1, 5], "branches": [2, 6], "functions": [3, 7]}}}
    write_tables([run], tmp_path)
    with (tmp_path / "coverage.csv").open() as stream:
        assert list(csv.reader(stream))[1] == ["cjson", "C1", "2", "0", "1", "2", "3", "4"]
    assert '"cjson/C1/2":{"cJSON.c":[[1,5],[2,6],[3,7]]}' in (tmp_path / "modules.json").read_text()
