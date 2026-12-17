import json

import status
from run_slot import Attempt


def make_campaign(folder, runs):
    """runs：[(配置, trial, 種子的 hash, 紀錄檔內容)]，全部都是已完成的執行。"""
    slots = [{"target": "cjson", "config": config, "trial": trial} for config, trial, *_ in runs]
    (folder / "schedule.json").write_text(json.dumps({"blocks": [{"id": "b", "seconds": 1, "slots": slots}]}))
    attempt = Attempt(folder / "b", 1, len(runs))
    for slot, (config, _, digest, log) in enumerate(runs):
        command = ["fuzzer", *(["-dict=/seeds/dict.txt"] if config == "C2" else []), "corpus"]
        attempt.mark(slot, "started", **slots[slot], seed_sha256=digest, command=command)
        (attempt.slot(slot) / "fuzzer.log").write_text(log)
        attempt.mark(slot, "done")


GOOD = [("C0", 1, "c0", ""), ("C1", 1, "g1", ""), ("C2", 1, "g1", "Dictionary: 9 entries\n"), ("C3", 1, "c3", ""),
        ("C0", 2, "c0", ""), ("C1", 2, "g2", ""), ("C2", 2, "g2", "Dictionary: 8 entries\n"), ("C3", 2, "c3", "")]


def test_correct_campaign_passes(tmp_path):
    make_campaign(tmp_path, GOOD)
    assert status.check(tmp_path)


def test_contamination_is_reported(tmp_path, capsys):
    cases = {"字典的載入情況不對": (1, ("C1", 1, "g1", "Dictionary: 9 entries\n")),
             "每次執行的種子不一致": (2, ("C2", 1, "other", "Dictionary: 9 entries\n")),
             "不同配置用了內容相同的種子": (3, ("C3", 1, "c0", ""))}
    for number, (message, (slot, run)) in enumerate(cases.items()):
        folder = tmp_path / str(number)
        folder.mkdir()
        runs = [*GOOD]
        runs[slot] = run
        if run[0] == "C3":
            runs[7] = ("C3", 2, "c0", "")
        make_campaign(folder, runs)
        assert not status.check(folder)
        assert message in capsys.readouterr().out


def test_dictionary_must_be_loaded_in_c2(tmp_path):
    runs = [*GOOD]
    runs[2] = ("C2", 1, "g1", "no dictionary here\n")
    make_campaign(tmp_path, runs)
    assert not status.check(tmp_path)


def test_missing_seeds_are_found_before_the_start(tmp_path, capsys):
    make_campaign(tmp_path, GOOD[:3])
    seeds = tmp_path / "seeds/cjson"
    (seeds / "C0").mkdir(parents=True)
    (seeds / "llm/g01/seeds").mkdir(parents=True)
    assert not status.ready(tmp_path, tmp_path / "seeds")  # C2 的字典還沒有
    assert capsys.readouterr().out.count("缺少") == 1
    (seeds / "llm/g01/dict.txt").write_text("")
    assert status.ready(tmp_path, tmp_path / "seeds")


def test_wait_fails_when_a_block_was_skipped(tmp_path, capsys):
    make_campaign(tmp_path, GOOD[:2])
    for slot in (0, 1):
        (tmp_path / f"finished-{slot}.json").write_text("{}")
    assert status.wait(tmp_path)
    Attempt(tmp_path / "b", status.MAX_ATTEMPTS, 2).mark(0, "failed", reason="x")
    assert not status.wait(tmp_path)
    assert "已跳過" in capsys.readouterr().out
