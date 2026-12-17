import json
import sys

import baseline
import pytest
from baseline import choose_threshold
from schedule import make_blocks


@pytest.mark.parametrize(("groups", "expected"), [
    ([100] * 10, (95, 190)),                    # 沒有一組達到最低的候選
    ([190, 195] + [100] * 8, (95, 190)),        # 剛好 2 組，仍可接受
    ([190, 190, 195] + [100] * 7, (98, 196)),   # 3 組達到 95%，改用下一個
    ([199] * 10, (99, 198)),                    # 全部都不符合，用最高的
])
def test_lowest_share_that_at_most_two_groups_reach(groups, expected):
    assert choose_threshold(200, groups) == expected


def test_threshold_is_rounded_up():
    assert choose_threshold(484, [0])[1] == 460  # 95% 是 459.8


def test_missing_seed_groups_stop_the_decision(tmp_path, monkeypatch):
    (tmp_path / "schedule.json").write_text(json.dumps({"blocks": make_blocks("cjson", range(1, 3), 60)}))
    for name in ("C0", "C3", "llm/g01/seeds"):
        (tmp_path / "seeds/cjson" / name).mkdir(parents=True)
    monkeypatch.setattr(sys, "argv", ["baseline", str(tmp_path / "schedule.json"), str(tmp_path),
                                      "--seeds", str(tmp_path / "seeds")])
    with pytest.raises(SystemExit, match="g02"):
        baseline.main()
    assert not (tmp_path / "analysis.json").exists()
